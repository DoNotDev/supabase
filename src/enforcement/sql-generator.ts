// packages/providers/supabase/src/enforcement/sql-generator.ts

/**
 * @fileoverview SQL Generator
 * @description Generates PostgreSQL CREATE TABLE, CHECK constraints, RLS policies,
 * updated_at and audit triggers from entity definitions (Supabase-compatible): the Postgres
 * enforcement of the rules `@donotdev/core` defines (`describeEntity`, `uploadStorageOf`),
 * built from the app's entities and the app's own rules (`EnforcementRules`, loaded by the
 * caller from the app's install). Turned into migration files and applied by
 * `supabaseEnforcement` (`./index.ts`).
 *
 * @version 0.2.0
 * @since 0.0.1
 * @author AMBROISE PARK Consulting
 */

import type {
  EnforcedEntityDescriptor,
  EnforcedFieldDescriptor,
  EnforcementReport,
  EnforcementRules,
  EntityAccessDescriptor,
  FieldEditRule,
  ValueKind,
} from '@donotdev/core/server';

import { ENFORCEMENT_ERROR_CODES, EnforcementError, isObjectLike } from './errors';
import { toPostgresRegex } from './pgRegex';
import { buildEntityChecks, checkConstraintSql, sqlText } from './sqlChecks';
import {
  mirrorFunctionsSql,
  mirrorsOf,
  mirrorTriggersSql,
  readConditionsSql,
  ruleColumnsOf,
  ruleIndexesSql,
  staleMirrorTriggersSql,
} from './sqlReadRules';
import { FRAMEWORK_MARKER, POLICY_MARKER } from './sqlMarker';
import {
  combineBucketRules,
  storageSql,
  type StorageField,
  type StorageReader,
  type StorageWriter,
  type UploadStorageRule,
} from './storageSql';
import { uniqueIndexesOf, uniqueIndexesSql } from './sqlUniqueKeys';

/**
 * Statuses hidden from non-admin users in SELECT RLS policies.
 * Mirrors HIDDEN_STATUSES from @donotdev/core/schemas (packages/core/schemas/src/common/visibility.ts).
 * The enforcement entry imports no runtime code from @donotdev/core (the CLI inlines it), so
 * the constant is duplicated here.
 */
const HIDDEN_STATUSES: readonly string[] = ['draft', 'deleted'];

/** Role hierarchy levels — mirrors @donotdev/core roleHierarchy. */
const ROLE_LEVEL: Record<string, number> = {
  guest: 0,
  user: 1,
  admin: 2,
  super: 3,
};

/**
 * Access level of an operation only the server performs (service role): no policy is written
 * for it, so `anon` and `authenticated` (whatever their `app_metadata.role`, `super` included)
 * get nothing through PostgREST. Mirrors `SERVER_ONLY` of @donotdev/core.
 */
const SERVER_ONLY = 'server';

/**
 * Column type of a new column, from the descriptor value kind. Existing columns are
 * never altered (`ADD COLUMN IF NOT EXISTS`).
 */
const KIND_TO_SQL: Readonly<Record<ValueKind, string>> = {
  text: 'text',
  number: 'numeric',
  integer: 'integer',
  boolean: 'boolean',
  date: 'date',
  time: 'time',
  timestamp: 'timestamptz',
  json: 'jsonb',
  ref: 'uuid',
};

/** Technical field keys from entity (camelCase) - we emit these as fixed SQL columns */
const TECHNICAL_KEYS = new Set([
  'id',
  'createdAt',
  'updatedAt',
  'createdById',
  'updatedById',
  'status',
]);

/**
 * Columns `anon` always selects on a guest-readable table: `id` and `status` (selected by
 * every adapter read, `buildSelectColumns`), `created_at` (a list's default order,
 * `DEFAULT_CRUD_SORT`: Postgres needs SELECT on a column to ORDER BY it) and `updated_at`
 * (sitemap `lastmod`, `SupabasePublicReader`). Mirrored by `PUBLIC_READER_BASE_COLUMNS` in
 * packages/providers/supabase/src/common/crudAdapter.ts.
 */
const ANON_BASE_COLUMNS: readonly string[] = ['id', 'status', 'created_at', 'updated_at'];

/**
 * Map entity access role to a SQL condition for RLS policies.
 * Respects 4-level hierarchy: guest(0) < user(1) < admin(2) < super(3).
 * Higher roles inherit access to lower-role resources.
 */
type AccessRole = 'guest' | 'user' | 'admin' | 'super' | string;
/** Entity shape the SQL generator reads (subset of defineEntity() output). */
export interface SqlEntity extends Record<string, unknown> {
  name: unknown;
  collection: string;
  fields?: unknown;
  // why: produced by defineEntity() (validated there: positive integers)
  rateLimit?: { create?: { max: number; windowSeconds: number } };
  /** Entity-carried SQL (`Entity.sql`), emitted verbatim after the generated SQL. */
  sql?: unknown;
}

/** True when `value` has a truthy `name` and a non-empty string `collection`. */
function isSqlEntity(value: unknown): value is SqlEntity {
  return (
    isObjectLike(value) &&
    !!value.name &&
    typeof value.collection === 'string' &&
    value.collection !== ''
  );
}

/**
 * Names the generated access SQL compares with, as the app's `@donotdev/core` resolves
 * them when the SQL is built (`USER_ROLES` / `SUBSCRIPTION_TIERS`, after the app's
 * `overrideUserRoles` / `overrideSubscriptionTiers` ran on import of its entity files).
 */
export interface AccessNames {
  /** Role of a visitor without a session (`USER_ROLES.GUEST`) */
  guestRole: string;
  /** Role of a signed-in visitor whose claims carry none (`USER_ROLES.USER`) */
  userRole: string;
  /** Tier of a visitor without a session or without subscription claims (`SUBSCRIPTION_TIERS.FREE`) */
  freeTier: string;
  /**
   * Roles lowest first: `USER_ROLES.GUEST`, `USER`, `ADMIN`, `SUPER` (levels 0 to 3 of
   * `hasRoleAccess`)
   */
  roles: readonly string[];
  /** Tier levels of `hasTierAccess` (`COMMON_TIER_CONFIGS`): tier name → level */
  tierLevels: Readonly<Record<string, number>>;
  /** The status `remove(id)` writes (`REMOVED_STATUS`): setting it is a delete */
  removedStatus: string;
}

/** Role keys of `USER_ROLES`, lowest first (the `hasRoleAccess` hierarchy). */
const ROLE_KEYS = ['GUEST', 'USER', 'ADMIN', 'SUPER'] as const;

/**
 * Access names of the app (see {@link AccessNames}).
 *
 * @param core - The app's core semantics (live `USER_ROLES` / `SUBSCRIPTION_TIERS`, tier levels)
 * @returns guest role, default signed-in role, free tier, roles in order, tier levels
 * @throws EnforcementError when one of them is missing or empty
 */
export function accessNames(core: EnforcementRules): AccessNames {
  const names = {
    guestRole: core.userRoles['GUEST'],
    userRole: core.userRoles['USER'],
    freeTier: core.subscriptionTiers['FREE'],
    removedStatus: core.removedStatus,
    ...Object.fromEntries(ROLE_KEYS.map((key) => [key, core.userRoles[key]])),
  };
  for (const [key, value] of Object.entries(names)) {
    if (typeof value !== 'string' || value === '') {
      throw new EnforcementError(
        `@donotdev/core USER_ROLES.GUEST / USER / ADMIN / SUPER, SUBSCRIPTION_TIERS.FREE and REMOVED_STATUS must be non-empty strings (${key} is ${JSON.stringify(value)})`,
        ENFORCEMENT_ERROR_CODES.CONFIGURATION_ERROR
      );
    }
  }
  return {
    // why: each checked to be a non-empty string just above
    guestRole: names.guestRole as string,
    userRole: names.userRole as string,
    freeTier: names.freeTier as string,
    roles: ROLE_KEYS.map((key) => core.userRoles[key] as string),
    tierLevels: core.tierLevels,
    removedStatus: names.removedStatus as string,
  };
}

/** SQL level of a role expression: `CASE expr WHEN 'guest' THEN 0 … END` (unknown: NULL). */
const roleLevelSql = (names: AccessNames, expr: string): string =>
  `CASE ${expr} ${names.roles.map((role, level) => `WHEN ${sqlText(role)} THEN ${level}`).join(' ')} END`;

/** SQL level of a tier expression, from the tier levels (unknown: NULL). */
const tierLevelSql = (names: AccessNames, expr: string): string =>
  `CASE ${expr} ${Object.entries(names.tierLevels)
    .map(([tier, level]) => `WHEN ${sqlText(tier)} THEN ${level}`)
    .join(' ')} END`;

/**
 * `isoTimestamp()` of valibot (`ISO_TIMESTAMP_REGEX`), the format `SubscriptionClaimsSchema`
 * requires for `subscriptionEnd` / `updatedAt`. Mirrored: the enforcement entry imports no valibot.
 */
const ISO_TIMESTAMP_SOURCE =
  '^\\d{4}-(?:0[1-9]|1[0-2])-(?:[12]\\d|0[1-9]|3[01])[T ](?:0\\d|1\\d|2[0-3])(?::[0-5]\\d){2}(?:\\.\\d{1,9})?(?:Z| ?[+-](?:0\\d|1\\d|2[0-3])(?::?[0-5]\\d)?)$';

/**
 * Framework SQL of the row access rule (`access.rowAuth`), emitted with the policies that
 * call it: `public.dndev_user_role()` (the caller's role: `guestRole` without a session, else
 * `app_metadata.role`, `userRole` when absent or empty, as the role thresholds read it),
 * `public.dndev_subscription_tier()` (the declared tier of `app_metadata.subscription`,
 * checked like `SubscriptionClaimsSchema`: no session, absent or null claims → `freeTier`;
 * malformed claims → NULL, so no tier rule passes; status and expiry are not checked, as the
 * framework's tier guards) and `public.dndev_passes_auth(required, role, tier)`: whether the
 * caller passes a page-access rule, the check of `can.navigate(PageAuth)` (`required`: signed
 * in; `role`: signed in with that role or above, `hasRoleAccess` levels of `names.roles`;
 * `tier`: that tier or above, `hasTierAccess` levels of `names.tierLevels`; an unknown role or
 * tier passes nothing; `required` NULL = no rule written: false, fail closed). All `STABLE`,
 * `SECURITY INVOKER`, re-runnable.
 *
 * @param names - Access names of the app ({@link accessNames})
 * @returns `CREATE OR REPLACE FUNCTION` statements
 *
 * @version 0.2.0
 * @since 0.3.1
 * @author AMBROISE PARK Consulting
 */
export function rowAuthFunctionsSql(names: AccessNames): string {
  const iso = sqlText(toPostgresRegex(ISO_TIMESTAMP_SOURCE));
  return `-- Framework row access rule: the caller's role and subscription tier from the session claims
${userRoleFunctionSql(names)}
CREATE OR REPLACE FUNCTION public.dndev_subscription_tier()
RETURNS text
LANGUAGE sql STABLE
SET search_path = ''
AS $$
  SELECT CASE
    WHEN auth.uid() IS NULL OR s IS NULL OR jsonb_typeof(s) = 'null' THEN ${sqlText(names.freeTier)}
    WHEN jsonb_typeof(s) = 'object'
      AND jsonb_typeof(s -> 'tier') = 'string'
      AND jsonb_typeof(s -> 'status') = 'string'
      AND (jsonb_typeof(s -> 'subscriptionEnd') = 'null'
           OR (jsonb_typeof(s -> 'subscriptionEnd') = 'string' AND (s ->> 'subscriptionEnd') ~ ${iso}))
      AND jsonb_typeof(s -> 'updatedAt') = 'string' AND (s ->> 'updatedAt') ~ ${iso}
      AND (NOT s ? 'isDefault' OR jsonb_typeof(s -> 'isDefault') = 'boolean')
      AND (NOT s ? 'cancelAtPeriodEnd' OR jsonb_typeof(s -> 'cancelAtPeriodEnd') = 'boolean')
      AND (NOT s ? 'subscriptionId' OR jsonb_typeof(s -> 'subscriptionId') IN ('string', 'null'))
      AND (NOT s ? 'customerId' OR jsonb_typeof(s -> 'customerId') IN ('string', 'null'))
      AND (NOT s ? 'features' OR (jsonb_typeof(s -> 'features') = 'array'
           AND NOT EXISTS (SELECT 1 FROM jsonb_array_elements(s -> 'features') AS f(v) WHERE jsonb_typeof(f.v) <> 'string')))
    THEN s ->> 'tier'
  END
  FROM (SELECT auth.jwt() -> 'app_metadata' -> 'subscription' AS s) AS claims
$$;

-- Whether the caller passes a page-access rule (can.navigate: required, role and above, tier and above)
CREATE OR REPLACE FUNCTION public.dndev_passes_auth(rule_required boolean, rule_role text, rule_tier text)
RETURNS boolean
LANGUAGE sql STABLE
SET search_path = ''
AS $$
  SELECT coalesce(
    rule_required IS NOT NULL
    AND (NOT rule_required OR auth.uid() IS NOT NULL)
    AND (rule_role IS NULL OR (auth.uid() IS NOT NULL
      AND ${roleLevelSql(names, 'public.dndev_user_role()')} >= ${roleLevelSql(names, 'rule_role')}))
    AND (rule_tier IS NULL
      OR ${tierLevelSql(names, 'public.dndev_subscription_tier()')} >= ${tierLevelSql(names, 'rule_tier')}),
    false)
$$;
`;
}

/**
 * `public.dndev_user_role()`: the caller's role, as the role thresholds read it (`guestRole`
 * without a session, else `app_metadata.role`, `userRole` when absent or empty). `STABLE`,
 * `SECURITY INVOKER`, re-runnable. Called by the row access rule
 * ({@link rowAuthFunctionsSql}) and the editable guard ({@link editableGuardFunctionSql}).
 *
 * @param names - Access names of the app ({@link accessNames})
 * @returns `CREATE OR REPLACE FUNCTION` statement
 *
 * @version 0.1.0
 * @since 0.3.1
 * @author AMBROISE PARK Consulting
 */
export function userRoleFunctionSql(names: AccessNames): string {
  return `CREATE OR REPLACE FUNCTION public.dndev_user_role()
RETURNS text
LANGUAGE sql STABLE
SET search_path = ''
AS $$
  SELECT CASE
    WHEN auth.uid() IS NULL THEN ${sqlText(names.guestRole)}
    ELSE coalesce(nullif(auth.jwt() -> 'app_metadata' ->> 'role', ''), ${sqlText(names.userRole)})
  END
$$;
`;
}

/**
 * SQLSTATE of the editable guard: `EDITABLE_GUARD_SQLSTATE` of `@donotdev/core` (the
 * Supabase adapter maps it to `permission-denied`). Mirrored: the enforcement entry imports
 * no runtime code from `@donotdev/core`; `sql-generator.access.test.ts` checks both are equal.
 */
export const EDITABLE_GUARD_SQLSTATE = 'DN403';

/** Level of `admin` in the role hierarchy: from it, the guard lets locked columns through. */
const ADMIN_LEVEL = ROLE_LEVEL['admin'] ?? 2;

/**
 * Framework trigger function of the editable guard: `public.dndev_editable_guard(rules[, removal])`,
 * fired `BEFORE INSERT OR UPDATE` per row. Only callers running as `anon` / `authenticated`
 * (`current_user`, the audit trigger's test: direct PostgREST writes) are checked; server
 * roles (`service_role`, a `SECURITY DEFINER` owner, `postgres` in migrations) are trusted.
 * `rules` (trigger argument, JSON from the entity descriptor's edit rules, built by
 * `buildEditableGuardSql`): one entry per guarded column, `{ column, create: [level, rule],
 * edit: [level, rule], empty? }`. A numeric level is the lowest role level that writes the
 * column (`hasRoleAccess` levels of `dndev_user_role()`; admins included: an
 * `editable: 'super'` column is super's); `null` is a lock (`never`, `program`, `derived`,
 * `technical`, `create-only`) that only admin and above pass. A caller who may not write a
 * column: an INSERT must leave it NULL (`empty`: its default, `'{}'` for an `_i18n`
 * companion) or at the column's own default (a `DEFAULT` an app migration set: its
 * expression evaluated again, cast to the column type, a sequence in it read with `currval`,
 * the value this insert drew; an identity column: its sequence's `currval`), an UPDATE must
 * not change it. A generated column (`GENERATED ALWAYS … STORED`) is never the caller's:
 * `NEW` does not hold its value in a `BEFORE` trigger, so it is skipped. A default whose
 * value changes at each evaluation (`random()`, `clock_timestamp()`, `gen_random_uuid()`)
 * cannot be told from a sent value: on such a restricted column an insert below its role is
 * refused (write it from server code). The catalog is read only for a value the caller's
 * role may not write. A `status` entry (an entity that declares its status rule) carries
 * `removed`: an UPDATE to the removed status is not its write. `removal` (second trigger
 * argument, `{ status, need: [level, rule] }`, when `access.delete` is above
 * `access.update`): an UPDATE that sets the removed status on a row not removed yet is a
 * delete, the caller reaches `need`.
 * Otherwise it raises
 * `<table>_<column>_not_editable: …` with SQLSTATE {@link EDITABLE_GUARD_SQLSTATE},
 * `DETAIL` `{"column", "rule"}` (JSON) and the fix as `HINT`.
 *
 * @param names - Access names of the app ({@link accessNames})
 * @returns `CREATE OR REPLACE FUNCTION` statement (re-runnable)
 *
 * @version 0.1.0
 * @since 0.3.1
 * @author AMBROISE PARK Consulting
 */
export function editableGuardFunctionSql(names: AccessNames): string {
  return `-- Framework editable guard: anon / authenticated callers write only the columns their role may (entity edit rules)
CREATE OR REPLACE FUNCTION public.dndev_editable_guard()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = ''
AS $$
DECLARE
  caller int;
  op text;
  new_row jsonb;
  old_row jsonb;
  rule jsonb;
  need jsonb;
  col text;
  attr record;
  own_expr text;
  own_value jsonb;
  removal jsonb;
BEGIN
  IF current_user NOT IN ('anon', 'authenticated') THEN
    RETURN NEW;
  END IF;
  caller := coalesce(${roleLevelSql(names, 'public.dndev_user_role()')}, -1);
  op := CASE TG_OP WHEN 'INSERT' THEN 'create' ELSE 'edit' END;
  new_row := to_jsonb(NEW);
  IF TG_OP = 'UPDATE' THEN
    old_row := to_jsonb(OLD);
  END IF;
  -- Removal: setting the removed status is a delete (access.delete above access.update)
  IF TG_OP = 'UPDATE' AND TG_NARGS > 1 THEN
    removal := TG_ARGV[1]::jsonb;
    IF new_row ->> 'status' = removal ->> 'status'
       AND (old_row ->> 'status') IS DISTINCT FROM (removal ->> 'status')
       AND caller < (removal -> 'need' ->> 0)::int THEN
      RAISE EXCEPTION '%_status_not_editable: role % may not set status % on update: it deletes the row (rule: %)',
        TG_TABLE_NAME, public.dndev_user_role(), removal ->> 'status', removal -> 'need' ->> 1
        USING ERRCODE = '${EDITABLE_GUARD_SQLSTATE}',
          DETAIL = jsonb_build_object('column', 'status', 'rule', removal -> 'need' ->> 1)::text,
          HINT = 'Deleting a row needs the entity''s access.delete role.';
    END IF;
  END IF;
  FOR rule IN SELECT value FROM jsonb_array_elements(TG_ARGV[0]::jsonb) LOOP
    need := rule -> op;
    IF jsonb_typeof(need -> 0) = 'number' THEN
      CONTINUE WHEN caller >= (need ->> 0)::int;
    ELSE
      CONTINUE WHEN caller >= ${ADMIN_LEVEL};
    END IF;
    col := rule ->> 'column';
    -- status: a removal is the removal rule's (above), not the status rule's
    CONTINUE WHEN TG_OP = 'UPDATE' AND rule ? 'removed' AND new_row ->> col = rule ->> 'removed';
    IF TG_OP = 'INSERT' THEN
      CONTINUE WHEN coalesce(new_row -> col, 'null'::jsonb) = coalesce(rule -> 'empty', 'null'::jsonb);
    ELSE
      CONTINUE WHEN (new_row -> col) IS NOT DISTINCT FROM (old_row -> col);
    END IF;
    -- A value the caller did not write: a generated column, or on insert the column's own default
    SELECT a.attgenerated, a.attidentity, pg_catalog.format_type(a.atttypid, a.atttypmod) AS type_name,
           pg_catalog.pg_get_expr(d.adbin, d.adrelid) AS default_expr
      INTO attr
      FROM pg_catalog.pg_attribute a
      LEFT JOIN pg_catalog.pg_attrdef d ON d.adrelid = a.attrelid AND d.adnum = a.attnum
     WHERE a.attrelid = TG_RELID AND a.attname = col AND NOT a.attisdropped;
    CONTINUE WHEN attr.attgenerated <> '';
    IF TG_OP = 'INSERT' THEN
      -- the default as it evaluated for this row: a sequence it reads at the value it just drew
      own_expr := CASE WHEN attr.attidentity <> ''
        THEN pg_catalog.format('pg_catalog.currval(%L)',
               pg_catalog.pg_get_serial_sequence(pg_catalog.format('%I.%I', TG_TABLE_SCHEMA, TG_TABLE_NAME), col))
        ELSE pg_catalog.replace(attr.default_expr, 'nextval(', 'currval(') END;
      IF own_expr IS NOT NULL THEN
        BEGIN
          EXECUTE pg_catalog.format('SELECT pg_catalog.to_jsonb((%s)::%s)', own_expr, attr.type_name) INTO own_value;
        EXCEPTION WHEN object_not_in_prerequisite_state THEN
          own_value := NULL; -- currval: the sequence drew nothing in this session, so the value was sent
        END;
        CONTINUE WHEN (new_row -> col) = own_value;
      END IF;
    END IF;
    RAISE EXCEPTION '%_%_not_editable: role % may not write % on % (rule: %)',
      TG_TABLE_NAME, col, public.dndev_user_role(), col, lower(TG_OP), need ->> 1
      USING ERRCODE = '${EDITABLE_GUARD_SQLSTATE}',
        DETAIL = jsonb_build_object('column', col, 'rule', need ->> 1)::text,
        HINT = 'Fix the field''s editable declaration in the entity, or write the column from server code (Edge function, RPC, trigger).';
  END LOOP;
  RETURN NEW;
END;
$$;
`;
}

/**
 * Framework function that guards a generated policy name:
 * `public.dndev_claim_policy(table, policy, command, shapes)`, called before each
 * generated policy is dropped and created again. A policy of that name whose comment
 * carries the framework marker (`dndev:`, {@link POLICY_MARKER}) is the framework's: the
 * call returns. One without it is adopted only when it is a permissive policy for every
 * role whose command and expressions equal, as Postgres prints them (`pg_get_expr`), one
 * of `shapes` (JSON `[{ using?, check? }]`: what this generator or an earlier one wrote
 * for that policy, before the marker existed); each shape is compared through a probe
 * policy created and dropped in the same transaction. Any other policy of that name was
 * written by hand: the call raises an exception naming the table, the policy and the fix,
 * written from the live policy, so the migration stops before replacing it. The fix drops
 * it and creates it again `AS RESTRICTIVE` under `<policy>_custom` (same command, roles and
 * expressions): permissive policies are OR-ed, so a hand-written one kept permissive beside
 * the generated policy would widen it, and `ALTER POLICY` cannot make a policy restrictive.
 * `SECURITY INVOKER`, re-runnable.
 *
 * @returns `CREATE OR REPLACE FUNCTION` statement
 *
 * @version 0.1.0
 * @since 0.3.1
 * @author AMBROISE PARK Consulting
 */
export function claimPolicyFunctionSql(): string {
  return `-- Framework policy names: a same-name policy without the ${FRAMEWORK_MARKER} marker stops the migration
CREATE OR REPLACE FUNCTION public.dndev_claim_policy(tbl regclass, policy_name name, command text, shapes jsonb)
RETURNS void
LANGUAGE plpgsql
SET search_path = ''
AS $$
DECLARE
  existing record;
  probed record;
  shape jsonb;
  probe name := left('dndev_probe_' || policy_name, 63);
  fix text;
BEGIN
  SELECT p.polcmd, p.polpermissive, p.polroles,
         pg_catalog.pg_get_expr(p.polqual, p.polrelid) AS qual,
         pg_catalog.pg_get_expr(p.polwithcheck, p.polrelid) AS with_check,
         coalesce(pg_catalog.obj_description(p.oid, 'pg_policy'), '') AS note
    INTO existing
    FROM pg_catalog.pg_policy p
   WHERE p.polrelid = tbl AND p.polname = policy_name;
  IF NOT FOUND OR existing.note LIKE '${FRAMEWORK_MARKER}%' THEN
    RETURN;
  END IF;
  IF existing.polpermissive AND existing.polroles = '{0}'::oid[] THEN
    FOR shape IN SELECT value FROM jsonb_array_elements(shapes) LOOP
      EXECUTE format('CREATE POLICY %I ON %s FOR %s%s%s', probe, tbl, command,
        CASE WHEN shape ? 'using' THEN format(' USING (%s)', shape ->> 'using') ELSE '' END,
        CASE WHEN shape ? 'check' THEN format(' WITH CHECK (%s)', shape ->> 'check') ELSE '' END);
      SELECT p.polcmd,
             pg_catalog.pg_get_expr(p.polqual, p.polrelid) AS qual,
             pg_catalog.pg_get_expr(p.polwithcheck, p.polrelid) AS with_check
        INTO probed
        FROM pg_catalog.pg_policy p
       WHERE p.polrelid = tbl AND p.polname = probe;
      EXECUTE format('DROP POLICY %I ON %s', probe, tbl);
      IF probed.polcmd = existing.polcmd
         AND probed.qual IS NOT DISTINCT FROM existing.qual
         AND probed.with_check IS NOT DISTINCT FROM existing.with_check THEN
        RETURN;
      END IF;
    END LOOP;
  END IF;
  fix := pg_catalog.format('DROP POLICY %I ON %s; CREATE POLICY %I ON %s AS RESTRICTIVE FOR %s TO %s%s%s;',
    policy_name, tbl, left(policy_name, 56) || '_custom', tbl,
    CASE existing.polcmd WHEN 'r' THEN 'SELECT' WHEN 'a' THEN 'INSERT' WHEN 'w' THEN 'UPDATE' WHEN 'd' THEN 'DELETE' ELSE 'ALL' END,
    CASE WHEN existing.polroles = '{0}'::oid[] THEN 'public'
         ELSE (SELECT pg_catalog.string_agg(pg_catalog.quote_ident(r.rolname), ', ' ORDER BY r.rolname)
                 FROM pg_catalog.pg_roles r WHERE r.oid = ANY (existing.polroles)) END,
    CASE WHEN existing.qual IS NULL THEN '' ELSE pg_catalog.format(' USING (%s)', existing.qual) END,
    CASE WHEN existing.with_check IS NULL THEN '' ELSE pg_catalog.format(' WITH CHECK (%s)', existing.with_check) END);
  RAISE EXCEPTION 'dndev: table % has a policy % that the framework did not write (no ${FRAMEWORK_MARKER} marker); the generated SQL would replace it. Keep it as a restriction on top of the generated policy, under its own name (a permissive policy beside the generated one would widen it; ALTER POLICY cannot make it restrictive), in a migration, then apply again: %',
    tbl, quote_ident(policy_name), fix
      USING ERRCODE = 'P0001',
        HINT = 'A rule wider than the entity''s access belongs in the entity (access, ownership), not in a policy.';
END;
$$;
`;
}

/**
 * Client IP of a PostgREST request in SQL: rightmost `x-forwarded-for` entry, else
 * `cf-connecting-ip`, else `'unknown'`, each checked against the IPv4 / IPv6 shape: the rule
 * of the Edge handler's `getClientIp` (packages/functions/src/supabase/baseFunction.ts).
 */
const CLIENT_IP_PATTERN = sqlText('^(?:[0-9]{1,3}[.]){3}[0-9]{1,3}$|^[0-9a-fA-F:]{2,45}$');

/**
 * Framework trigger function of the create rate limit (`Entity.rateLimit.create`):
 * `public.dndev_create_rate_limit(max, windowSeconds)`, fired `BEFORE INSERT` per row. It
 * counts one create per row through the framework's `public.rate_limit_check`, keyed
 * `<table>:create:uid:<auth.uid()>` for a signed-in caller, else
 * `<table>:create:ip:<client ip>` (rightmost `x-forwarded-for`, `cf-connecting-ip`,
 * `unknown`). Over the limit it raises `<table>_create_rate_limited` with SQLSTATE `PT429`
 * (PostgREST answers HTTP 429). Only requests made as `anon` / `authenticated` count (the
 * `role` setting PostgREST sets; a trigger inside a `SECURITY DEFINER` function called by
 * them counts too); server roles, migrations and SQL scripts are not limited.
 * `SECURITY DEFINER` (owner: the migration role) because `rate_limit_check` is executable by
 * `service_role` only. `rate_limit_check` lets `p_max_attempts` calls through and a refused
 * insert rolls its own count back, so `max` rows pass per window; the window is
 * fixed, from the caller's first counted create.
 *
 * @returns `CREATE OR REPLACE FUNCTION` statement (re-runnable)
 *
 * @version 0.1.0
 * @since 0.3.1
 * @author AMBROISE PARK Consulting
 */
export function createRateLimitFunctionSql(): string {
  return `-- Framework create rate limit (Entity.rateLimit.create), through public.rate_limit_check
CREATE OR REPLACE FUNCTION public.dndev_create_rate_limit()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
  caller uuid;
  headers json;
  forwarded text[];
  client_ip text;
  limit_result jsonb;
BEGIN
  IF coalesce(current_setting('role', true), 'none') NOT IN ('anon', 'authenticated') THEN
    RETURN NEW;
  END IF;
  caller := auth.uid();
  IF caller IS NULL THEN
    headers := nullif(current_setting('request.headers', true), '')::json;
    forwarded := string_to_array(headers ->> 'x-forwarded-for', ',');
    client_ip := nullif(btrim(forwarded[cardinality(forwarded)]), '');
    IF client_ip IS NULL OR client_ip !~ ${CLIENT_IP_PATTERN} THEN
      client_ip := nullif(btrim(headers ->> 'cf-connecting-ip'), '');
      IF client_ip IS NULL OR client_ip !~ ${CLIENT_IP_PATTERN} THEN
        client_ip := 'unknown';
      END IF;
    END IF;
  END IF;
  limit_result := public.rate_limit_check(
    TG_TABLE_NAME || ':create:' || CASE WHEN caller IS NOT NULL THEN 'uid:' || caller::text ELSE 'ip:' || client_ip END,
    TG_ARGV[0]::int,
    TG_ARGV[1]::bigint * 1000,
    TG_ARGV[1]::bigint * 1000
  );
  IF NOT (limit_result ->> 'allowed')::boolean THEN
    RAISE EXCEPTION '%_create_rate_limited: at most % creates per % seconds', TG_TABLE_NAME, TG_ARGV[0], TG_ARGV[1]
      USING ERRCODE = 'PT429';
  END IF;
  RETURN NEW;
END;
$$;
`;
}

/**
 * RLS condition of an access role (guest: anyone; user: signed in; admin: admin or super;
 * super). An unknown role admits nobody (`false`), reported through `warn`.
 */
function roleToSqlCondition(role: AccessRole, warn: (message: string) => void): string {
  switch (role) {
    case 'guest':
      // Anyone, including unauthenticated
      return 'true';
    case 'user':
      // Any authenticated user (user, admin, super)
      return 'auth.uid() IS NOT NULL';
    case 'admin':
      // Admin or super only
      return "(auth.jwt()->'app_metadata'->>'role') IN ('admin', 'super')";
    case 'super':
      // Super only
      return "(auth.jwt()->'app_metadata'->>'role') = 'super'";
    case SERVER_ONLY:
      // No API role (no policy is created for it: buildRlsSql)
      return 'false';
    default:
      // Unknown role → deny by default (safe). Log warning so developer is aware.
      warn(`Unknown access role "${role}" — defaulting to deny (false). Use guest|user|admin|super.`);
      return 'false';
  }
}

/**
 * Select-policy condition of a row access rule: the caller passes the row's rule
 * (`public.dndev_passes_auth` on the row's `required`, `role` and `tier` columns; a key not
 * given is NULL: no role / tier rule).
 *
 * @returns The condition, or null without a row access rule
 */
function rowAuthCondition(rowAuth: EntityAccessDescriptor['rowAuth']): string | null {
  if (!rowAuth) return null;
  const column = (field: string | undefined) => (field ? camelToSnake(field) : 'NULL');
  return `public.dndev_passes_auth(${column(rowAuth.required)}, ${column(rowAuth.role)}, ${column(rowAuth.tier)})`;
}

/**
 * Owner condition of an entity (`access.owners` of the descriptor, `ownership.ownerFields`):
 * the row's owner columns name the caller (`= auth.uid()`). The select policy ORs it (owners
 * read their rows whatever the read role, row status or row access rule); the update and
 * delete policies below admin require it. Compared as text, so uuid and text owner columns both work; the
 * caller's id is read once per statement (`(SELECT …)`).
 *
 * @returns The condition, or null without owner fields
 */
function ownerCondition(fields: readonly string[]): string | null {
  if (fields.length === 0) return null;
  const each = fields.map((field) => `${camelToSnake(field)}::text = (SELECT auth.uid()::text)`);
  return each.length === 1 ? each[0]! : `(${each.join(' OR ')})`;
}

/**
 * Owner condition of a created row (`access.owners`): every owner column is empty or names
 * the caller, so no row is created for another owner. `created_by_id` passes by itself: the
 * audit trigger stamps it with the caller (NULL for a guest) before the policy runs.
 *
 * @returns The condition, or null without owner fields
 */
function ownerOnCreateCondition(fields: readonly string[]): string | null {
  if (fields.length === 0) return null;
  const each = fields.map((field) => {
    const column = camelToSnake(field);
    return `(${column} IS NULL OR ${column}::text = (SELECT auth.uid()::text))`;
  });
  return each.length === 1 ? each[0]! : `(${each.join(' AND ')})`;
}

/**
 * Check of an insert policy: the create role; below admin, the owner columns of the new row
 * are empty or the caller ({@link ownerOnCreateCondition}), unless admin.
 *
 * @param role - `access.create`
 * @param owner - Owner-on-create condition, or null
 * @returns The policy expression
 */
function rowCreateCondition(role: string, owner: string | null, warn: (message: string) => void): string {
  const roleCond = roleToSqlCondition(role, warn);
  if (owner === null || isAdminLevel(role) || roleCond === 'false') return roleCond;
  const adminCond = roleToSqlCondition('admin', warn);
  return roleCond === 'true' ? `(${owner} OR ${adminCond})` : `((${roleCond}) AND ${owner}) OR ${adminCond}`;
}

/** True when `role` is admin or above (`hasRoleAccess` levels; unknown roles: not). */
function isAdminLevel(role: string): boolean {
  return (ROLE_LEVEL[role] ?? -1) >= ADMIN_LEVEL;
}

/**
 * Row condition of an update / delete policy: the operation's role; below admin, the caller
 * must also own the row (the owner condition) unless admin. Without owner fields, a role
 * below admin changes no row (defineEntity refuses such an entity; fail closed here).
 *
 * @param role - `access.update` / `access.delete`
 * @param owner - Owner condition ({@link ownerCondition}), or null
 * @returns The policy expression
 */
function rowWriteCondition(role: string, owner: string | null, warn: (message: string) => void): string {
  const roleCond = roleToSqlCondition(role, warn);
  if (isAdminLevel(role) || roleCond === 'false') return roleCond;
  const adminCond = roleToSqlCondition('admin', warn);
  const scoped = owner ?? 'false';
  return roleCond === 'true' ? `(${scoped} OR ${adminCond})` : `((${roleCond}) AND ${scoped}) OR ${adminCond}`;
}

/**
 * Level of an edit rule role in the role hierarchy (`hasRoleAccess`): the framework
 * names, then the app's role names (`USER_ROLES` overrides).
 *
 * @throws EnforcementError for a role outside the hierarchy (it would admit nobody)
 */
function editRoleLevel(role: string, names: AccessNames, where: string): number {
  // server-only: above every role a session carries
  if (role === SERVER_ONLY) return Math.max(...Object.values(ROLE_LEVEL), names.roles.length) + 1;
  const level = ROLE_LEVEL[role] ?? names.roles.indexOf(role);
  if (level < 0) {
    throw new EnforcementError(
      `${where}: editable role '${role}' is not a role of the hierarchy (${[...new Set([...Object.keys(ROLE_LEVEL), ...names.roles])].join(', ')})`,
      ENFORCEMENT_ERROR_CODES.GENERATION_ERROR
    );
  }
  return level;
}

/** `[level, rule]` of a guard entry: a role's level and name, or null and the lock. */
function guardNeed(rule: FieldEditRule, names: AccessNames, where: string): [number | null, string] {
  return 'role' in rule ? [editRoleLevel(rule.role, names, where), rule.role] : [null, rule.locked];
}

/**
 * Guard entries of an entity (`public.dndev_editable_guard` argument): every checked field
 * (`access.checked`) some role below admin may not write on create or on edit, with its
 * `_i18n` companion (empty value `{}`), from the descriptor's edit rules.
 */
function guardRulesOf(
  entity: SqlEntity,
  descriptor: EnforcedEntityDescriptor,
  names: AccessNames
): GuardRule[] {
  const rules: GuardRule[] = [];
  for (const name of descriptor.access.checked) {
    const field = descriptor.fields[name];
    if (!field) continue;
    const where = `${String(entity.name)}.${name}`;
    const create = guardNeed(field.editRule.create, names, where);
    const edit = guardNeed(field.editRule.edit, names, where);
    if (create[0] === 0 && edit[0] === 0) continue;
    rules.push({
      column: camelToSnake(name),
      create,
      edit,
      ...(name === 'status' && { removed: names.removedStatus }),
    });
    if (field.companion) rules.push({ column: camelToSnake(field.companion), create, edit, empty: {} });
  }
  return rules;
}

/**
 * Lowest role that may write an upload field's files: per operation the stricter of the
 * field's edit rule (a lock: admin, who writes through locks) and the entity's access role
 * (create: `access.create`, edit: `access.update`), then the lower of create and edit.
 *
 * @throws EnforcementError when guests may write it: the storage policies would let anyone
 *   write and delete every file of the bucket
 */
function uploadWriter(
  field: EnforcedFieldDescriptor,
  access: EntityAccessDescriptor,
  names: AccessNames,
  where: string
): StorageWriter {
  const writerOf = (rule: FieldEditRule, entityRole: string): StorageWriter => {
    const fieldWriter =
      'role' in rule
        ? { level: editRoleLevel(rule.role, names, where), role: rule.role }
        : { level: ADMIN_LEVEL, role: 'admin' };
    const entityWriter = { level: editRoleLevel(entityRole, names, where), role: entityRole };
    return fieldWriter.level >= entityWriter.level ? fieldWriter : entityWriter;
  };
  const create = writerOf(field.editRule.create, access.roles.create);
  const edit = writerOf(field.editRule.edit, access.roles.update);
  const writer = create.level <= edit.level ? create : edit;
  if (writer.level <= 0) {
    throw new EnforcementError(
      `${where}: guests may upload to this field, so its storage policies would let anyone write and delete every file of the bucket. Give the field (editable) or the entity (access.create / access.update) a signed-in role ('user' or above).`,
      ENFORCEMENT_ERROR_CODES.GENERATION_ERROR
    );
  }
  return writer;
}

/**
 * Who may read an upload field's files, from its visibility (`visibleAt`):
 * - Public files (a public bucket: anyone with the URL reads them): the field must be
 *   guest-visible, else generation fails (files of restricted fields never land in a public
 *   bucket).
 * - Private files (signed URLs, created by the reader): the stricter of the field's
 *   visibility and the entity's read role (`access.read`). A guest-visible private field,
 *   or a visibility no storage policy can check (`owner`, `technical`, `hidden`: the storage
 *   object does not know its row), fails generation.
 *
 * @returns The reader of a private field, null for a public one
 * @throws EnforcementError on a restricted public field or an unsupported private visibility
 */
function uploadReader(
  field: EnforcedFieldDescriptor,
  rule: UploadStorageRule,
  access: EntityAccessDescriptor,
  names: AccessNames,
  where: string
): StorageReader | null {
  const visibleAt = field.visibleAt;
  if (!rule.private) {
    if (visibleAt !== 'guest') {
      throw new EnforcementError(
        `${where}: visibility '${visibleAt}' but its files go to the public bucket '${rule.bucket}', where anyone with the URL reads them. Make the field private (fieldSpecific: { private: true, bucket: '<private bucket>' }: signed URLs for '${visibleAt}' and above), or guest-visible.`,
        ENFORCEMENT_ERROR_CODES.GENERATION_ERROR
      );
    }
    return null;
  }
  const level = ROLE_LEVEL[visibleAt] ?? names.roles.indexOf(visibleAt);
  if (level <= 0) {
    throw new EnforcementError(
      level === 0
        ? `${where}: private files visible to guests: anyone could list and read the bucket '${rule.bucket}'. Drop fieldSpecific.private (a public bucket), or give the field a signed-in visibility ('user' or above).`
        : `${where}: private files need a role visibility (${[...new Set([...Object.keys(ROLE_LEVEL), ...names.roles])].filter((r) => r !== 'guest').join(', ')}), got '${visibleAt}': a storage policy cannot check it (the file does not know its row).`,
      ENFORCEMENT_ERROR_CODES.GENERATION_ERROR
    );
  }
  const entityReader = { level: editRoleLevel(access.roles.read, names, where), role: access.roles.read };
  return entityReader.level > level ? entityReader : { level, role: visibleAt };
}

/** True when some entity's select policy calls the row access rule functions. */
function usesRowAuth(accesses: readonly EntityAccessDescriptor[]): boolean {
  return accesses.some((access) => access.rowAuth !== null);
}

/** One generated RLS policy: name, command, expressions, and the shapes it may replace. */
interface PolicySpec {
  name: string;
  command: 'SELECT' | 'INSERT' | 'UPDATE' | 'DELETE';
  using?: string;
  check?: string;
  /** Earlier generated forms of this policy, adopted when found without the marker */
  legacy: { using?: string; check?: string }[];
}

/** Entity operation whose role a policy command checks. */
const POLICY_OPERATION: Readonly<Record<PolicySpec['command'], keyof EntityAccessDescriptor['roles']>> = {
  SELECT: 'read',
  INSERT: 'create',
  UPDATE: 'update',
  DELETE: 'delete',
};

/**
 * Policies of an entity's table, from the descriptor's access (see `buildRlsSql`):
 * - select: the read role; below admin, rows in a hidden status, rows whose row access rule
 *   (`rowAuth`) the caller does not pass and rows failing a read condition (`readWhen`, AND)
 *   are for admins; owners read theirs;
 * - insert: the create role; below admin, the new row's owner columns empty or the caller;
 * - update / delete: the role; below admin, only rows the caller owns (owner condition,
 *   the select policy's expression), or admin; update checks it on the old row (USING)
 *   and on the new one (WITH CHECK), so a row cannot be handed to another owner.
 * Each carries the forms earlier generators wrote for the same roles (`legacy`).
 *
 * @param tableName - Collection (table) name
 * @param access - Entity access of the descriptor
 * @param warn - Generation warnings (an unknown role)
 * @returns select, insert, update, delete policies
 */
function rlsPolicies(
  tableName: string,
  access: EntityAccessDescriptor,
  warn: (message: string) => void
): PolicySpec[] {
  const { roles } = access;
  const adminCond = roleToSqlCondition('admin', warn);

  // When read access is below admin, hide draft/deleted rows from non-admins.
  // Admins+ always see everything. HIDDEN_STATUSES mirrors the framework SSOT.
  const readCond = roleToSqlCondition(roles.read, warn);
  const rule = rowAuthCondition(access.rowAuth);
  const conditions = readConditionsSql(access.readWhen, tableName);
  let selectCond: string;
  if (!isAdminLevel(roles.read)) {
    const statusList = HIDDEN_STATUSES.map((s) => `'${s}'`).join(', ');
    // Either the row is visible (not hidden status, the caller passes the row's rule when
    // the entity has a row access rule, every read condition holds) OR the user is admin+
    const parts = [`status NOT IN (${statusList})`, rule, conditions].filter((part): part is string => part !== null);
    const visible = parts.length === 1 ? parts[0]! : `(${parts.join(' AND ')})`;
    selectCond =
      readCond === 'true'
        ? `(${visible} OR ${adminCond})`
        : `(${readCond}) AND (${visible} OR ${adminCond})`;
  } else {
    selectCond = readCond;
  }
  const owner = ownerCondition(access.owners);
  const legacySelect = selectCond;
  if (owner !== null) selectCond = `(${selectCond}) OR ${owner}`;

  const insertCond = rowCreateCondition(roles.create, ownerOnCreateCondition(access.owners), warn);
  const updateCond = rowWriteCondition(roles.update, owner, warn);
  const deleteCond = rowWriteCondition(roles.delete, owner, warn);

  return [
    { name: `${tableName}_select`, command: 'SELECT', using: selectCond, legacy: [{ using: legacySelect }] },
    {
      name: `${tableName}_insert`,
      command: 'INSERT',
      check: insertCond,
      legacy: [{ check: roleToSqlCondition(roles.create, warn) }],
    },
    {
      name: `${tableName}_update`,
      command: 'UPDATE',
      using: updateCond,
      check: updateCond,
      legacy: [{ using: roleToSqlCondition(roles.update, warn) }],
    },
    {
      name: `${tableName}_delete`,
      command: 'DELETE',
      using: deleteCond,
      legacy: [{ using: roleToSqlCondition(roles.delete, warn) }],
    },
  ];
}

/** One guarded column of the editable guard (trigger argument). */
interface GuardRule {
  column: string;
  create: [number | null, string];
  edit: [number | null, string];
  empty?: Record<string, never>;
  /** `status` (a declared rule): the removed status, a delete the removal rule decides */
  removed?: string;
}

/** Removal rule of the editable guard (second trigger argument): setting `status` to it is a delete. */
interface GuardRemoval {
  status: string;
  need: [number, string];
}

/** True when some entity has a create rate limit (its trigger calls the framework function). */
function usesCreateRateLimit(entities: readonly SqlEntity[]): boolean {
  return entities.some((entity) => entity.rateLimit?.create !== undefined);
}

/**
 * The entities a build emits: every valid entity (a name and a non-empty collection), or with
 * `only` the listed collections (feature-owned ones accepted).
 *
 * @param entities - The app's entities, in order
 * @param only - Collections to emit alone (`dn generate sql --only`)
 * @returns Every valid entity, and the selected ones
 * @throws EnforcementError when `only` names a collection no entity has
 */
export function selectEntities(
  entities: readonly unknown[],
  only: readonly string[] | undefined
): { all: SqlEntity[]; selected: SqlEntity[] } {
  const all = entities.filter(isSqlEntity);
  if (!only) return { all, selected: all };
  const available = all.map((e) => e.collection);
  const unknown = only.filter((c) => !available.includes(c));
  if (unknown.length > 0) {
    throw new EnforcementError(
      `Unknown collection(s) for --only: ${unknown.join(', ')}. Available: ${available.join(', ') || '(none)'}`,
      ENFORCEMENT_ERROR_CODES.GENERATION_ERROR
    );
  }
  return { all, selected: all.filter((e) => only.includes(e.collection)) };
}

/**
 * Audit trigger function of the generated tables (`BEFORE INSERT OR UPDATE`).
 *
 * Trust rule: the function is `SECURITY INVOKER`, so `current_user` is the role
 * running the statement. PostgREST runs a direct REST call as the JWT role
 * (`anon` / `authenticated`): those writes are untrusted and their creation
 * metadata is stamped by the database: INSERT sets `created_by_id = auth.uid()`
 * and `created_at = now()`, UPDATE keeps `OLD.created_by_id` / `OLD.created_at`.
 * Every other role (`service_role` in Edge Functions, the owner of a
 * `SECURITY DEFINER` RPC, `postgres` in migrations and imports) is trusted and
 * keeps the values it writes (explicit attribution, backdating, erasure); an
 * INSERT without `created_by_id` gets `auth.uid()`. `updated_by_id` is always
 * `auth.uid()`; `updated_at` is stamped by the `set_updated_at` trigger.
 *
 * @param functionName - SQL function name (`set_audit_fields`, or `set_audit_fields_<table>`)
 * @returns `CREATE OR REPLACE FUNCTION` statement (re-runnable)
 *
 * @version 0.1.0
 * @since 0.3.7
 * @author AMBROISE PARK Consulting
 */
export function auditFieldsFunctionSql(functionName: string): string {
  return `CREATE OR REPLACE FUNCTION ${functionName}()
RETURNS TRIGGER AS $$
BEGIN
  IF current_user IN ('anon', 'authenticated') THEN
    IF TG_OP = 'INSERT' THEN
      NEW.created_by_id = auth.uid();
      NEW.created_at = now();
    ELSE
      NEW.created_by_id = OLD.created_by_id;
      NEW.created_at = OLD.created_at;
    END IF;
  ELSIF TG_OP = 'INSERT' THEN
    NEW.created_by_id = COALESCE(NEW.created_by_id, auth.uid());
  END IF;
  NEW.updated_by_id = auth.uid();
  RETURN NEW;
END;
$$ LANGUAGE plpgsql SECURITY INVOKER;
`;
}

function camelToSnake(str: string): string {
  return str.replace(/[A-Z]/g, (c) => `_${c.toLowerCase()}`);
}

/**
 * Generator for PostgreSQL migration from entity definitions.
 * Emits: CREATE TABLE (technical columns + one column per field, typed from the
 * descriptor value kind), CHECK constraints from the descriptor (`sqlChecks.ts`,
 * NOT VALID, idempotent), unique indexes of `uniqueKeys` (`sqlUniqueKeys.ts`), RLS
 * (select policy: role threshold, hidden statuses, row access rule
 * `access.rowAuth` through `rowAuthFunctionsSql`), `anon` column privileges of
 * guest-readable entities (`buildAnonGrantsSql`), `anon` insert privileges (guest creates
 * only, `buildAnonInsertGrantsSql`), trigger for updated_at, audit trigger
 * (`auditFieldsFunctionSql`: creation metadata stamped for direct PostgREST writes), create
 * rate limit trigger (`rateLimit.create`, `createRateLimitFunctionSql`).
 * Warns at generation when non-admins read rows holding fields above `user` visibility.
 * Entity-carried SQL (`Entity.sql`) is written last for each entity (see `buildEntitySql`);
 * `only` limits the run to some collections, into one new migration (never `*_entity_tables.sql`).
 * Entities: what the caller's `EnforcementSource` gives (in tooling: the app's entity files,
 * then those of the framework features its `appConfig` turns on and has installed, deduped by
 * collection, the app's file wins). A feature turned off just stops being emitted: no DROP is
 * ever generated.
 *
 * The descriptor comes from the app's `@donotdev/core` (`EnforcementRules`, loaded from the
 * app's install by the caller), so a custom field type without value shape fails the
 * generation (fail loud). Builds strings only: files and the database are `./index.ts`'s.
 */
export class SqlGenerator {
  /**
   * @param report - Where generation warnings go (unknown role, restricted fields readable by
   *   row owners, a row rule without effect)
   */
  constructor(private readonly report: EnforcementReport) {}

  /** Generation warning (see the constructor). */
  private readonly warn = (message: string): void => this.report.warn(message);

  /** Validate and return a safe SQL identifier for table/collection name. */
  private safeTableName(collection: string): string {
    if (!/^[a-zA-Z0-9_]+$/.test(collection)) {
      throw new EnforcementError(
        `Invalid collection name for SQL: "${collection}". Only [a-zA-Z0-9_] allowed.`,
        ENFORCEMENT_ERROR_CODES.VALIDATION_ERROR
      );
    }
    return `"${collection.replace(/"/g, '""')}"`;
  }

  private buildTableSql(entity: SqlEntity, core: EnforcementRules): string {
    const tableName = this.safeTableName(entity.collection);
    const descriptor = core.describeEntity(entity);
    const columns: string[] = [];

    columns.push('id uuid PRIMARY KEY DEFAULT gen_random_uuid()');
    columns.push('created_at timestamptz NOT NULL DEFAULT now()');
    columns.push('updated_at timestamptz NOT NULL DEFAULT now()');
    columns.push('created_by_id uuid');
    columns.push('updated_by_id uuid');
    columns.push(`status text NOT NULL DEFAULT '${core.defaultStatus}'`);

    const fields = isObjectLike(entity.fields) ? entity.fields : {};
    for (const [key, field] of Object.entries(fields)) {
      if (TECHNICAL_KEYS.has(key)) continue;
      if (!isObjectLike(field)) continue;
      const described = descriptor.fields[key];
      if (!described) {
        throw new EnforcementError(
          `${String(entity.name)}.${key}: no descriptor (field missing from describeEntity)`,
          ENFORCEMENT_ERROR_CODES.GENERATION_ERROR
        );
      }
      const colName = camelToSnake(key);
      columns.push(`${colName} ${KIND_TO_SQL[described.value.kind]}`);
      // Translated field: other languages in a companion map (utils/entityTranslations)
      if (field.i18n === true) {
        columns.push(`${colName}_i18n jsonb NOT NULL DEFAULT '{}'::jsonb`);
      }
    }

    const columnList = columns.join(',\n  ');
    const createSql = `CREATE TABLE IF NOT EXISTS ${tableName} (\n  ${columnList}\n);`;

    // CREATE TABLE IF NOT EXISTS is a no-op on an existing table, so a field
    // added to the entity later would never reach the database. Add every
    // column that is missing (the primary key always exists). Type changes and
    // removed fields are not migrated: those need a hand-written migration.
    const addColumns = columns
      .slice(1)
      .map((column) => `ALTER TABLE ${tableName} ADD COLUMN IF NOT EXISTS ${column};`)
      .join('\n');

    // Defaults on pre-existing tables (CREATE TABLE IF NOT EXISTS is a no-op when the table
    // exists): set only on a column that has none, so a default the app chose (e.g. status
    // 'draft' in a migration) survives every apply
    const alterDefaults = [
      ['id', 'gen_random_uuid()'],
      ['created_at', 'now()'],
      ['updated_at', 'now()'],
      ['status', `'${core.defaultStatus}'`],
    ]
      .map(
        ([column, value]) =>
          `DO $$ BEGIN IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_attrdef d JOIN pg_catalog.pg_attribute a ON a.attrelid = d.adrelid AND a.attnum = d.adnum WHERE d.adrelid = '${tableName.replace(/'/g, "''")}'::regclass AND a.attname = '${column}') THEN ALTER TABLE ${tableName} ALTER COLUMN ${column} SET DEFAULT ${value}; END IF; END $$;`
      )
      .join('\n');

    return `${createSql}\n\n${addColumns}\n\n${alterDefaults}`;
  }

  /** CHECK constraints of the entity (design doc §5), one idempotent DO block each. */
  private buildChecksSql(entity: SqlEntity, core: EnforcementRules): string {
    this.safeTableName(entity.collection);
    const checks = buildEntityChecks(
      entity,
      core.describeEntity(entity),
      core.hiddenStatuses
    );
    if (checks.length === 0) return '';
    return [
      `-- CHECK constraints for ${entity.collection} (NOT VALID: existing rows are not checked; list violations with \`dndev db-check\`, VALIDATE in a later migration)`,
      ...checks.map(checkConstraintSql),
    ].join('\n\n');
  }

  /**
   * Unique indexes of the entity's `uniqueKeys` (`sqlUniqueKeys.ts`: case-insensitive text,
   * empty values unchecked, soft-deleted rows out, drafts out with `skipForDrafts`; existing
   * duplicates fail the migration), plus the drop of the framework unique indexes it no
   * longer declares.
   */
  private buildUniqueKeysSql(entity: SqlEntity, core: EnforcementRules): string {
    this.safeTableName(entity.collection);
    return uniqueIndexesSql(
      entity.collection,
      uniqueIndexesOf(entity, core.describeEntity(entity), core.removedStatus)
    );
  }

  /**
   * Column privileges of `anon` for an entity readable by guests (`access.read` guest).
   * RLS selects rows only; a guest's direct PostgREST read would return every column of a
   * visible row. `anon` keeps SELECT on `id`, `status` (the adapter selects both on every
   * read), `created_at` (a list's default order), `updated_at` (sitemap `lastmod`, read by
   * `SupabasePublicReader`) and the columns
   * of the fields whose visibility is `guest` (with their `_i18n` companion). Table-level REVOKE drops every column grant too, so a re-run applies
   * exactly the entity's list. `authenticated` is not restricted: pros and admins share
   * that role (see {@link warnRestrictedFields}).
   *
   * @returns The REVOKE / GRANT statements, or '' when guests cannot read the entity
   */
  private buildAnonGrantsSql(entity: SqlEntity, core: EnforcementRules): string {
    const descriptor = core.describeEntity(entity);
    if (descriptor.access.roles.read !== 'guest') return '';
    const tableName = this.safeTableName(entity.collection);
    const columns = new Set(ANON_BASE_COLUMNS);
    for (const [key, field] of Object.entries(descriptor.fields)) {
      if (field.visibleAt !== 'guest') continue;
      columns.add(camelToSnake(key));
      if (field.companion) columns.add(camelToSnake(field.companion));
    }
    return [
      `-- Guest column privileges for ${entity.collection}: anon reads the guest-visible columns only`,
      `REVOKE SELECT ON ${tableName} FROM anon;`,
      `GRANT SELECT (${[...columns].join(', ')}) ON ${tableName} TO anon;`,
    ].join('\n');
  }

  /**
   * Insert privileges of `anon`. Every table: `REVOKE INSERT … FROM anon` (Supabase grants it
   * by default; only guest-create entities need it). `access.create` guest: `anon` inserts
   * `id` (the Supabase CRUD adapter mints it, since a guest may not read the row back) and
   * the columns of the fields a write may set (descriptor `write` other than `never`, with
   * their `_i18n` companion: `status` included, `created_*` / `updated_*` excluded: the audit
   * trigger stamps them, `created_by_id` stays NULL for a guest). Which rows, the RLS insert
   * policy decides. Entity-carried SQL, written after, may grant more.
   *
   * @returns The REVOKE (and GRANT) statements
   */
  private buildAnonInsertGrantsSql(entity: SqlEntity, core: EnforcementRules): string {
    const tableName = this.safeTableName(entity.collection);
    const revoke = `REVOKE INSERT ON ${tableName} FROM anon;`;
    const descriptor = core.describeEntity(entity);
    if (descriptor.access.roles.create !== 'guest') {
      return [
        `-- Guest inserts for ${entity.collection}: none (access.create=${descriptor.access.roles.create})`,
        revoke,
      ].join('\n');
    }
    const columns = new Set(['id']);
    for (const [key, field] of Object.entries(descriptor.fields)) {
      if (field.write === 'never') continue;
      columns.add(camelToSnake(key));
      if (field.companion) columns.add(camelToSnake(field.companion));
    }
    return [
      `-- Guest inserts for ${entity.collection}: anon writes the id and the writable columns (RLS decides the rows)`,
      revoke,
      `GRANT INSERT (${[...columns].join(', ')}) ON ${tableName} TO anon;`,
    ].join('\n');
  }

  /**
   * Create rate limit trigger of an entity (`rateLimit.create`): `BEFORE INSERT … FOR EACH
   * ROW` calling {@link createRateLimitFunctionSql}'s function with `max` and `windowSeconds`.
   * Without a limit the framework-named trigger is dropped (a removed limit is removed from
   * the database on the next run).
   *
   * @returns DROP (and CREATE) TRIGGER statements
   */
  private buildRateLimitTriggerSql(entity: SqlEntity): string {
    const tableName = this.safeTableName(entity.collection);
    const trigger = `${entity.collection}_create_rate_limit`;
    const drop = `DROP TRIGGER IF EXISTS ${trigger} ON ${tableName};`;
    const limit = entity.rateLimit?.create;
    if (!limit) return drop;
    for (const [key, value] of Object.entries(limit)) {
      if (!Number.isSafeInteger(value) || value <= 0) {
        throw new EnforcementError(
          `${String(entity.name)}: rateLimit.create.${key} must be a positive integer, got ${JSON.stringify(value)}`,
          ENFORCEMENT_ERROR_CODES.GENERATION_ERROR
        );
      }
    }
    return `-- Create rate limit for ${entity.collection}: ${limit.max} rows per caller per ${limit.windowSeconds} s
${drop}
CREATE TRIGGER ${trigger}
  BEFORE INSERT ON ${tableName}
  FOR EACH ROW
  EXECUTE PROCEDURE public.dndev_create_rate_limit('${limit.max}', '${limit.windowSeconds}');`;
  }

  /**
   * Generation-time warning: app fields whose visibility is above `user` on an entity whose
   * rows non-admins read (`access.read` guest or user). The database enforces rows (RLS) and,
   * for `anon`, columns ({@link buildAnonGrantsSql}); an authenticated caller reading the row
   * through PostgREST gets those columns too. The base fields are the framework's own row
   * metadata and are not listed.
   *
   * @returns The warning text, or null when there is nothing to warn about
   */
  private warnRestrictedFields(entity: SqlEntity, core: EnforcementRules): string | null {
    const descriptor = core.describeEntity(entity);
    const { read } = descriptor.access.roles;
    if (isAdminLevel(read) || read === SERVER_ONLY) return null;
    const restricted = Object.entries(descriptor.fields)
      .filter(([key, field]) => !TECHNICAL_KEYS.has(key) && field.visibleAt !== 'guest' && field.visibleAt !== 'user')
      .map(([key, field]) => `${key} (${field.visibleAt})`);
    if (restricted.length === 0) return null;
    const message = `${String(entity.name)}: ${restricted.join(', ')} readable by row owners via direct API; DB enforces rows only (and guest columns for anon).`;
    this.warn(message);
    return message;
  }

  /**
   * RLS of an entity, from the descriptor's access (`describeEntity(entity).access`):
   * - select: the read role; below admin, rows in a hidden status, rows whose row access
   *   rule (`rowAuth`) the caller does not pass and rows failing a read condition (`readWhen`,
   *   AND-ed into the same policy) are for admins; owners read theirs;
   * - insert: the create role; below admin, the new row's owner columns empty or the caller
   *   (no row is created for another owner);
   * - update / delete: the role; below admin, only rows the caller owns (owner condition,
   *   the select policy's expression), or admin; update checks it on the old row (USING)
   *   and on the new one (WITH CHECK), so a row cannot be handed to another owner.
   * An operation whose role is server-only (`'server'`) gets no policy: only the service role
   * (which bypasses row-level security) reaches it.
   * Each policy is claimed first (`public.dndev_claim_policy`: a same-name policy the
   * framework did not write stops the migration; the shapes it adopts are the current
   * policy, the forms written before the marker, the policy generated while the operation
   * had any other role of the hierarchy, and the select policy without the entity's read
   * conditions), dropped, created, and marked
   * (`COMMENT … 'dndev:policy'`).
   *
   * @param tableName - Collection (table) name
   * @param access - Entity access of the descriptor
   * @returns The RLS statements
   */
  private buildRlsSql(tableName: string, access: EntityAccessDescriptor): string {
    const quoted = this.safeTableName(tableName);
    const { roles } = access;
    if (isAdminLevel(roles.read) && access.rowAuth) {
      this.warn(
        `${tableName}: access.rowAuth has no effect: only admins read it (access.read=${roles.read}), and admins read every row.`
      );
    }
    const policies = rlsPolicies(tableName, access, this.warn);
    // What the generator wrote for this policy while the entity had another role for its
    // operation: the framework's own policy, adopted like the forms written before the marker
    const quiet = (): void => {};
    for (const policy of policies) {
      const op = POLICY_OPERATION[policy.command];
      for (const role of Object.keys(ROLE_LEVEL)) {
        if (role === roles[op]) continue;
        const earlier = rlsPolicies(tableName, { ...access, roles: { ...roles, [op]: role } }, quiet).find(
          (candidate) => candidate.name === policy.name
        )!;
        policy.legacy.push(
          {
            ...(earlier.using !== undefined && { using: earlier.using }),
            ...(earlier.check !== undefined && { check: earlier.check }),
          },
          ...earlier.legacy
        );
      }
    }
    // The select policy as generated before the entity declared its read conditions
    if (access.readWhen.length > 0) {
      const select = policies.find((policy) => policy.command === 'SELECT')!;
      const before = rlsPolicies(tableName, { ...access, readWhen: [] }, quiet).find(
        (candidate) => candidate.command === 'SELECT'
      )!;
      select.legacy.push({ using: before.using! }, ...before.legacy);
    }
    const owner = ownerCondition(access.owners);

    const ownerNote = owner === null ? '' : `, owners=${access.owners.map(camelToSnake).join(',')}`;
    const rowAuth = access.rowAuth;
    const readWhenNote =
      access.readWhen.length > 0 ? `, readWhen=${readConditionsSql(access.readWhen, tableName)}` : '';
    const ruleNote = rowAuth
      ? `, rowAuth=${[
          `required:${camelToSnake(rowAuth.required)}`,
          rowAuth.role ? `role:${camelToSnake(rowAuth.role)}` : '',
          rowAuth.tier ? `tier:${camelToSnake(rowAuth.tier)}` : '',
        ]
          .filter(Boolean)
          .join(',')}`
      : '';

    const claims = policies.map((policy) => {
      const shape = (p: { using?: string; check?: string }) => ({
        ...(p.using !== undefined && { using: p.using }),
        ...(p.check !== undefined && { check: p.check }),
      });
      const shapes = [shape(policy), ...policy.legacy.map(shape)].filter(
        (candidate, i, all) => all.findIndex((other) => JSON.stringify(other) === JSON.stringify(candidate)) === i
      );
      return `SELECT public.dndev_claim_policy(${sqlText(quoted)}::regclass, ${sqlText(policy.name)}, '${policy.command}', ${sqlText(JSON.stringify(shapes))}::jsonb);`;
    });
    // a server-only operation keeps no policy: claimed and dropped, never created
    const creates = policies.filter((policy) => roles[POLICY_OPERATION[policy.command]] !== SERVER_ONLY).map(
      (policy) =>
        `CREATE POLICY "${policy.name}" ON ${quoted}\n  FOR ${policy.command}` +
        (policy.using !== undefined ? ` USING (${policy.using})` : '') +
        (policy.check !== undefined ? `${policy.using !== undefined ? '\n ' : ''} WITH CHECK (${policy.check})` : '') +
        `;\nCOMMENT ON POLICY "${policy.name}" ON ${quoted} IS '${POLICY_MARKER}';`
    );

    return `
-- RLS Policies for ${tableName}
-- Access rules: read=${roles.read}, create=${roles.create}, update=${roles.update}, delete=${roles.delete}${ruleNote}${readWhenNote}${ownerNote}
ALTER TABLE ${quoted} ENABLE ROW LEVEL SECURITY;

-- Policies of the generated names: a hand-written one (no ${FRAMEWORK_MARKER} marker) stops the migration
${claims.join('\n')}

-- Drop existing policies if they exist (idempotent re-runs)
${policies.map((policy) => `DROP POLICY IF EXISTS "${policy.name}" ON ${quoted};`).join('\n')}

-- Create policies (marked as the framework's)
${creates.join('\n\n')}
`;
  }

  /**
   * Editable guard of an entity: the `BEFORE INSERT OR UPDATE` trigger
   * `<table>_editable_guard` calling `public.dndev_editable_guard` (see
   * {@link editableGuardFunctionSql}) with the edit rules of the columns some role below
   * admin may not write, from the descriptor (`access.checked` fields, `editRule`; an
   * `_i18n` companion follows its field). No such column: the trigger is dropped.
   *
   * @param entity - Entity (name, collection)
   * @param descriptor - Its descriptor
   * @param names - Access names of the app (custom role names in edit rules)
   * @returns DROP (and CREATE) TRIGGER statements
   * @throws EnforcementError when an edit rule names a role outside the role hierarchy
   */
  private buildEditableGuardSql(
    entity: SqlEntity,
    descriptor: EnforcedEntityDescriptor,
    names: AccessNames
  ): string {
    const tableName = this.safeTableName(entity.collection);
    const trigger = `${entity.collection}_editable_guard`;
    const drop = `DROP TRIGGER IF EXISTS ${trigger} ON ${tableName};`;
    const rules = guardRulesOf(entity, descriptor, names);
    // Removal by update (status set to the removed status) is a delete: when access.delete is
    // above access.update, the guard asks for the delete role
    const { roles } = descriptor.access;
    const where = String(entity.name);
    const deleteLevel = editRoleLevel(roles.delete, names, `${where} access.delete`);
    const removal: GuardRemoval | null =
      deleteLevel > editRoleLevel(roles.update, names, `${where} access.update`)
        ? { status: names.removedStatus, need: [deleteLevel, roles.delete] }
        : null;
    if (rules.length === 0 && removal === null) return drop;
    const what = [...rules.map((r) => r.column), ...(removal ? [`removal (access.delete=${roles.delete})`] : [])];
    return `-- Editable guard for ${entity.collection}: ${what.join(', ')}
${drop}
CREATE TRIGGER ${trigger}
  BEFORE INSERT OR UPDATE ON ${tableName}
  FOR EACH ROW
  EXECUTE PROCEDURE public.dndev_editable_guard(${sqlText(JSON.stringify(rules))}${removal ? `, ${sqlText(JSON.stringify(removal))}` : ''});`;
  }

  /**
   * Read rules outside the policies (`sqlReadRules.ts`): the framework indexes of each emitted
   * table's read rule columns (read conditions, mirror references), then the mirror fields of
   * the emitted entities (the two framework functions, each mirror's pull and push triggers and
   * its reconcile statements), checked against their source entities. With `stale`, framework
   * mirror triggers no entity of the app declares any more are dropped (every entity is known).
   *
   * @param all - Every entity of the app (mirror sources)
   * @param selected - The entities emitted
   * @param core - The app's rules
   * @param stale - Drop the mirror triggers no entity declares (a whole build)
   * @returns The statements
   * @throws EnforcementError on a mirror whose source is missing, of another kind, itself a
   *   mirror, or less visible than the mirror
   */
  private buildReadRulesSql(
    all: readonly SqlEntity[],
    selected: readonly SqlEntity[],
    core: EnforcementRules,
    stale: boolean
  ): string {
    const describe = (entity: unknown) => core.describeEntity(entity);
    const parts = selected.map((entity) => {
      this.safeTableName(entity.collection);
      return ruleIndexesSql(entity.collection, ruleColumnsOf(describe(entity)));
    });
    const mirrors = mirrorsOf(selected, all, describe);
    if (mirrors.length > 0) parts.push(mirrorFunctionsSql(), mirrorTriggersSql(mirrors));
    if (stale) {
      parts.push(staleMirrorTriggersSql(all.map((entity) => entity.collection), mirrorsOf(all, all, describe)));
    }
    return parts.join('\n\n');
  }

  /**
   * Entity-carried SQL (`Entity.sql`): custom policies, functions, grants, views, written
   * verbatim after the entity's generated SQL, under a header naming the entity.
   *
   * @returns The block, or '' when the entity carries no SQL
   */
  private buildEntitySql(entity: SqlEntity): string {
    if (entity.sql === undefined) return '';
    if (typeof entity.sql !== 'string') {
      throw new EnforcementError(
        `${String(entity.name)}: entity.sql must be a string`,
        ENFORCEMENT_ERROR_CODES.GENERATION_ERROR
      );
    }
    const body = entity.sql.trim();
    if (body === '') return '';
    return `-- Entity SQL: ${String(entity.name)} (${entity.collection})\n${body}\n`;
  }

  private buildTriggerSql(tableName: string): string {
    const quoted = this.safeTableName(tableName);
    const triggerName = `${tableName}_updated_at`;
    return `
CREATE OR REPLACE FUNCTION set_updated_at()
RETURNS TRIGGER AS $$
BEGIN
  NEW.updated_at = now();
  RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS ${triggerName} ON ${quoted};
CREATE TRIGGER ${triggerName}
  BEFORE UPDATE ON ${quoted}
  FOR EACH ROW
  EXECUTE PROCEDURE set_updated_at();
`;
  }

  private buildTriggerSqlPerTable(tableName: string): string {
    const quoted = this.safeTableName(tableName);
    const updatedAtTrigger = `${tableName}_updated_at`;
    const auditTrigger = `${tableName}_audit`;
    return `
CREATE OR REPLACE FUNCTION set_updated_at_${tableName}()
RETURNS TRIGGER AS $$
BEGIN
  NEW.updated_at = now();
  RETURN NEW;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS ${updatedAtTrigger} ON ${quoted};
CREATE TRIGGER ${updatedAtTrigger}
  BEFORE UPDATE ON ${quoted}
  FOR EACH ROW
  EXECUTE PROCEDURE set_updated_at_${tableName}();

${auditFieldsFunctionSql(`set_audit_fields_${tableName}`)}
DROP TRIGGER IF EXISTS ${auditTrigger} ON ${quoted};
CREATE TRIGGER ${auditTrigger}
  BEFORE INSERT OR UPDATE ON ${quoted}
  FOR EACH ROW
  EXECUTE PROCEDURE set_audit_fields_${tableName}();
`;
  }

  /**
   * One entity's migration (`dn generate sql --no-single-file`): its table, checks, unique
   * keys, the framework functions it calls, policies, grants, triggers, guard, read rule
   * indexes and mirrors, rate limit and entity SQL. No storage rules (a bucket's rule needs
   * every entity), no drop of stale mirror triggers. A mirror's push trigger goes on its
   * parent's table: the parent's migration must come first.
   *
   * @param entity - The entity
   * @param entityFileName - Where it comes from (header comment)
   * @param core - The app's rules
   * @param all - Every entity of the app (mirror sources)
   * @returns The migration content
   * @throws EnforcementError when the entity has no name or collection
   */
  entityMigrationSql(
    entity: unknown,
    entityFileName: string,
    core: EnforcementRules,
    all: readonly unknown[]
  ): string {
    if (!isSqlEntity(entity)) {
      throw new EnforcementError(
        `Entity in ${entityFileName} missing name or collection`,
        ENFORCEMENT_ERROR_CODES.GENERATION_ERROR
      );
    }

    const tableName = entity.collection;
    const tableSql = this.buildTableSql(entity, core);
    const checksSql = this.buildChecksSql(entity, core);
    const uniqueSql = this.buildUniqueKeysSql(entity, core);
    const descriptor = core.describeEntity(entity);
    const ruleSql = this.frameworkFunctionsSql([descriptor.access], core);
    const rlsSql = this.buildRlsSql(tableName, descriptor.access);
    const grantsSql = this.buildAnonGrantsSql(entity, core);
    const insertGrantsSql = this.buildAnonInsertGrantsSql(entity, core);
    this.warnRestrictedFields(entity, core);
    const triggerSql = [
      this.buildTriggerSqlPerTable(tableName),
      this.buildEditableGuardSql(entity, descriptor, accessNames(core)),
    ].join('\n');
    const readRulesSql = this.buildReadRulesSql(all.filter(isSqlEntity), [entity], core, false);
    const rateLimitSql = [
      usesCreateRateLimit([entity]) ? createRateLimitFunctionSql() : '',
      this.buildRateLimitTriggerSql(entity),
    ]
      .filter(Boolean)
      .join('\n');
    const entitySql = this.buildEntitySql(entity);

    return `-- Auto-generated from entity: ${entity.name} (${entityFileName})
-- Do not edit by hand; re-run SQL generator to regenerate.

${tableSql}
${checksSql}
${uniqueSql}
${ruleSql}
${rlsSql}
${grantsSql}
${insertGrantsSql}
${triggerSql}
${readRulesSql}
${rateLimitSql}
${entitySql}`;
  }

  /**
   * Framework functions the generated policies and triggers call: the policy-name claim
   * ({@link claimPolicyFunctionSql}), the caller's role (with the row access rule functions
   * when an entity has a row rule, {@link rowAuthFunctionsSql}) and the editable guard
   * ({@link editableGuardFunctionSql}). All `CREATE OR REPLACE`.
   */
  private frameworkFunctionsSql(
    accesses: readonly EntityAccessDescriptor[],
    core: EnforcementRules
  ): string {
    const names = accessNames(core);
    return [
      claimPolicyFunctionSql(),
      usesRowAuth(accesses) ? rowAuthFunctionsSql(names) : userRoleFunctionSql(names),
      editableGuardFunctionSql(names),
    ].join('\n');
  }

  /**
   * Storage rules of the entities' upload fields ({@link storageSql}): each field's rule from
   * the app's @donotdev/core (`uploadStorageOf`), its writer and reader from the descriptor
   * ({@link uploadWriter}, {@link uploadReader}), one combined rule per bucket.
   *
   * @param entities - Every entity of the app (a bucket's rule needs all its fields)
   * @param core - Core semantics of the app
   * @returns The SQL, empty without upload fields
   * @throws EnforcementError on an invalid upload option, a guest-writable upload field, a
   *   restricted field with public files, or a bucket both public and private
   */
  private buildStorageSql(entities: readonly SqlEntity[], core: EnforcementRules): string {
    if (entities.length === 0) return '';
    const uploadStorageOf = core.uploadStorageOf;
    const names = accessNames(core);
    const fields: StorageField[] = [];
    for (const entity of entities) {
      if (!isObjectLike(entity.fields)) continue;
      const descriptor = core.describeEntity(entity);
      for (const [name, field] of Object.entries(entity.fields)) {
        if (!isObjectLike(field) || typeof field.type !== 'string') continue;
        const where = `${String(entity.name)}.${name}`;
        let rule: ReturnType<typeof uploadStorageOf>;
        try {
          // why: an entity field object (type + options), checked by uploadStorageOf
          rule = uploadStorageOf(field as { type: string; options?: { fieldSpecific?: unknown } }, where);
        } catch (error) {
          throw new EnforcementError(
            error instanceof Error ? error.message : String(error),
            ENFORCEMENT_ERROR_CODES.GENERATION_ERROR
          );
        }
        if (!rule) continue;
        const described = descriptor.fields[name];
        if (!described) {
          throw new EnforcementError(
            `${where}: not in the entity descriptor (describeEntity)`,
            ENFORCEMENT_ERROR_CODES.GENERATION_ERROR
          );
        }
        fields.push({
          where,
          rule,
          writer: uploadWriter(described, descriptor.access, names, where),
          reader: uploadReader(described, rule, descriptor.access, names, where),
        });
      }
    }
    return storageSql(combineBucketRules(fields), (role) => roleToSqlCondition(role, this.warn));
  }

  /**
   * The app's entity SQL in one script (`*_entity_tables.sql`, what `dn deploy` applies), or,
   * with `only`, the listed collections alone (`dn generate sql --only`): tables, checks and
   * unique keys, the framework functions, policies, storage rules (from every entity: a
   * bucket's rule combines all its fields), grants, triggers and guards, read rule indexes and
   * mirror fields (sources from every entity), rate limits, entity SQL last. Re-runnable on a live database: it never drops a table, a column or data.
   *
   * @param entities - Every entity of the app, in order
   * @param selected - The entities to emit ({@link selectEntities})
   * @param core - The app's rules
   * @param only - Collections emitted alone, when `selected` comes from `only` (header)
   * @returns The script
   * @throws EnforcementError on an entity breaking a rule the database cannot enforce
   */
  wholeSql(
    entities: readonly SqlEntity[],
    selected: readonly SqlEntity[],
    core: EnforcementRules,
    only: readonly string[] | undefined
  ): string {
    const parts: string[] = [
      only
        ? `-- Auto-generated for entities: ${selected.map((e) => e.collection).join(', ')} (dn generate sql --only; do not edit by hand)`
        : '-- Auto-generated entity tables (Do not edit by hand; re-run SQL generator.)',
      '',
    ];

    for (const entity of selected) {
      parts.push(this.buildTableSql(entity, core));
      parts.push('');
    }

    // CHECKs after every table: all columns exist
    for (const entity of selected) {
      const checksSql = this.buildChecksSql(entity, core);
      if (checksSql) {
        parts.push(checksSql);
        parts.push('');
      }
      parts.push(this.buildUniqueKeysSql(entity, core), '');
    }

    // Framework functions the policies and triggers call, before them
    parts.push(
      this.frameworkFunctionsSql(
        selected.map((e) => core.describeEntity(e).access),
        core
      )
    );

    for (const entity of selected) {
      parts.push(this.buildRlsSql(entity.collection, core.describeEntity(entity).access));
    }

    // Storage rules of the upload fields: from every entity, also with --only (a bucket's
    // rule combines all its fields)
    const storage = this.buildStorageSql(entities, core);
    if (storage) parts.push(storage);

    for (const entity of selected) {
      const grantsSql = this.buildAnonGrantsSql(entity, core);
      if (grantsSql) parts.push(grantsSql, '');
      parts.push(this.buildAnonInsertGrantsSql(entity, core), '');
      this.warnRestrictedFields(entity, core);
    }

    const triggerFunc =
      'CREATE OR REPLACE FUNCTION set_updated_at()\nRETURNS TRIGGER AS $$\nBEGIN\n  NEW.updated_at = now();\n  RETURN NEW;\nEND;\n$$ LANGUAGE plpgsql;\n';
    parts.push(triggerFunc);

    parts.push(auditFieldsFunctionSql('set_audit_fields'));

    for (const entity of selected) {
      const tn = entity.collection;
      const q = this.safeTableName(tn);
      parts.push(`
DROP TRIGGER IF EXISTS ${tn}_updated_at ON ${q};
CREATE TRIGGER ${tn}_updated_at
  BEFORE UPDATE ON ${q}
  FOR EACH ROW
  EXECUTE PROCEDURE set_updated_at();

DROP TRIGGER IF EXISTS ${tn}_audit ON ${q};
CREATE TRIGGER ${tn}_audit
  BEFORE INSERT OR UPDATE ON ${q}
  FOR EACH ROW
  EXECUTE PROCEDURE set_audit_fields();
`);
      parts.push(this.buildEditableGuardSql(entity, core.describeEntity(entity), accessNames(core)), '');
    }

    // Read rule indexes and mirror fields: after the editable guards (a mirror's pull trigger
    // sorts after the guard of its table), the reconcile statements after every trigger
    parts.push(this.buildReadRulesSql(entities, selected, core, true), '');

    // Create rate limits: the framework function once, then each table's trigger (or its drop)
    if (usesCreateRateLimit(selected)) {
      parts.push(createRateLimitFunctionSql());
    }
    for (const entity of selected) {
      parts.push(this.buildRateLimitTriggerSql(entity), '');
    }

    // Entity-carried SQL last: every generated table, policy, grant and trigger exists
    for (const entity of selected) {
      const entitySql = this.buildEntitySql(entity);
      if (entitySql) parts.push(entitySql);
    }

    return parts.join('\n');
  }
}
