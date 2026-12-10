// packages/providers/supabase/src/enforcement/__tests__/sql-generator.access.test.ts
// Generated access SQL: row access rule (`access.rowAuth`) in the select policy, guest insert
// privileges, create rate limit trigger (`rateLimit.create`). Database behaviour of the same
// SQL: db/access.test.sql (run.sh, docker). From entity files: tooling's
// enforcement-generator.test.ts.

import { createRequire } from 'node:module';
import { pathToFileURL } from 'node:url';

import { beforeAll, describe, expect, it } from 'vitest';

import { testReport, testRules } from './testRules';
import type { EntityAccessDescriptor, EnforcementRules } from '@donotdev/core/server';
import {
  EDITABLE_GUARD_SQLSTATE,
  SqlGenerator,
  accessNames,
  claimPolicyFunctionSql,
  createRateLimitFunctionSql,
  editableGuardFunctionSql,
  rowAuthFunctionsSql,
} from '../sql-generator';
import {
  contractNoteEntity,
  ownedTaskEntity,
  ruleTipEntity,
  brandEntity,
  guestSubmissionEntity,
} from '@dndev/test-entities';

let core: EnforcementRules;
beforeAll(async () => {
  core = testRules();
});

type Internals = {
  buildRlsSql(table: string, access: EntityAccessDescriptor): string;
  buildEditableGuardSql(e: unknown, d: unknown, names: unknown): string;
  buildAnonInsertGrantsSql(e: unknown, c: EnforcementRules): string;
  buildRateLimitTriggerSql(e: unknown): string;
};
const g = (): Internals =>
  new SqlGenerator(testReport()) as unknown as Internals;

/** Descriptor access (`describeEntity(entity).access`) of a hand-made access. */
const acc = (
  roles: Partial<EntityAccessDescriptor['roles']> & { rowAuth?: EntityAccessDescriptor['rowAuth'] },
  owners: string[] = []
): EntityAccessDescriptor => {
  const { rowAuth = null, ...rest } = roles;
  return {
    roles: { create: 'admin', read: 'guest', update: 'admin', delete: 'admin', ...rest },
    owners,
    rowAuth,
    checked: [],
    readWhen: [],
  };
};

/** The `USING (…)` of the select policy. */
const selectUsing = (sql: string): string =>
  /FOR SELECT USING \((.*)\);\n/.exec(sql)?.[1] ?? '';

const HIDDEN = "status NOT IN ('draft', 'deleted')";
const ADMIN = "(auth.jwt()->'app_metadata'->>'role') IN ('admin', 'super')";
const SUPER = "(auth.jwt()->'app_metadata'->>'role') = 'super'";
const RULE = 'public.dndev_passes_auth(rule_required, rule_role, rule_tier)';

describe('row access rule in the select policy', () => {
  it('required, role and tier: the caller passes the row rule, with the draft / deleted hiding, admins read all', () => {
    const sql = g().buildRlsSql('rule_tips', core.describeEntity(ruleTipEntity).access);
    expect(selectUsing(sql)).toBe(`((${HIDDEN} AND ${RULE}) OR ${ADMIN})`);
    expect(sql).toContain(
      '-- Access rules: read=guest, create=admin, update=admin, delete=admin, rowAuth=required:rule_required,role:rule_role,tier:rule_tier'
    );
  });

  it('required only: no role and no tier rule (NULL)', () => {
    const sql = g().buildRlsSql('t', acc({ read: 'guest', rowAuth: { required: 'signedInOnly' } }));
    expect(selectUsing(sql)).toBe(
      `((${HIDDEN} AND public.dndev_passes_auth(signed_in_only, NULL, NULL)) OR ${ADMIN})`
    );
  });

  it('on top of the role threshold (read user)', () => {
    const sql = g().buildRlsSql('t', acc({
      read: 'user',
      rowAuth: { required: 'ruleRequired', tier: 'ruleTier' },
    }));
    expect(selectUsing(sql)).toBe(
      `(auth.uid() IS NOT NULL) AND ((${HIDDEN} AND public.dndev_passes_auth(rule_required, NULL, rule_tier)) OR ${ADMIN})`
    );
  });

  it('without a row access rule the policy is unchanged', () => {
    expect(selectUsing(g().buildRlsSql('t', acc({ read: 'guest' })))).toBe(`(${HIDDEN} OR ${ADMIN})`);
  });

  it('admin-read entity: no effect (admins read every row)', () => {
    const sql = g().buildRlsSql('t', acc({ read: 'admin', rowAuth: { required: 'ruleRequired' } }));
    expect(selectUsing(sql)).toBe(ADMIN);
  });
});

describe('owner read (ownership.ownerFields)', () => {
  const OWNER = 'created_by_id::text = (SELECT auth.uid()::text)';

  it('admin-read entity: admins, or the row owner', () => {
    const sql = g().buildRlsSql('t', acc({ read: 'admin' }, ['createdById']));
    expect(selectUsing(sql)).toBe(`(${ADMIN}) OR ${OWNER}`);
    expect(sql).toContain('-- Access rules: read=admin, create=admin, update=admin, delete=admin, owners=created_by_id');
  });

  it('several owner fields: any of them; on top of a public read', () => {
    const sql = g().buildRlsSql('t', acc({ read: 'guest' }, ['providerId', 'customerId']));
    expect(selectUsing(sql)).toBe(
      `((${HIDDEN} OR ${ADMIN})) OR (provider_id::text = (SELECT auth.uid()::text) OR customer_id::text = (SELECT auth.uid()::text))`
    );
  });

  it('no owner fields: the policy is unchanged', () => {
    expect(selectUsing(g().buildRlsSql('t', acc({ read: 'admin' })))).toBe(ADMIN);
  });
});

describe('update / delete: owners below admin (descriptor access)', () => {
  const OWNER = 'created_by_id::text = (SELECT auth.uid()::text)';
  const policy = (sql: string, name: string): string =>
    new RegExp(`CREATE POLICY "${name}" ON "t"\\n  ([^;]*);`).exec(sql)?.[1] ?? '';

  it('update user + owners: role AND owner, or admin, on the old row and the new one', () => {
    const sql = g().buildRlsSql('t', acc({ update: 'user', delete: 'guest' }, ['createdById']));
    const cond = `((auth.uid() IS NOT NULL) AND ${OWNER}) OR ${ADMIN}`;
    expect(policy(sql, 't_update')).toBe(`FOR UPDATE USING (${cond})\n  WITH CHECK (${cond})`);
    expect(policy(sql, 't_delete')).toBe(`FOR DELETE USING ((${OWNER} OR ${ADMIN}))`);
  });

  it('admin thresholds keep the role condition alone, with WITH CHECK on update', () => {
    const sql = g().buildRlsSql('t', acc({}));
    expect(policy(sql, 't_update')).toBe(`FOR UPDATE USING (${ADMIN})\n  WITH CHECK (${ADMIN})`);
    expect(policy(sql, 't_delete')).toBe(`FOR DELETE USING (${ADMIN})`);
  });

  it('create below admin + owners: the new row is owned by nobody or the caller, or admin', () => {
    const sql = g().buildRlsSql('t', acc({ create: 'user', update: 'user' }, ['ownerId', 'createdById']));
    const own = '((owner_id IS NULL OR owner_id::text = (SELECT auth.uid()::text)) AND (created_by_id IS NULL OR created_by_id::text = (SELECT auth.uid()::text)))';
    expect(policy(sql, 't_insert')).toBe(`FOR INSERT WITH CHECK (((auth.uid() IS NOT NULL) AND ${own}) OR ${ADMIN})`);
    // guests (no owner): the owner columns stay empty
    expect(policy(g().buildRlsSql('t', acc({ create: 'guest' }, ['ownerId'])), 't_insert')).toBe(
      `FOR INSERT WITH CHECK (((owner_id IS NULL OR owner_id::text = (SELECT auth.uid()::text)) OR ${ADMIN}))`
    );
    // admin creates: the role alone; no owners: the role alone
    expect(policy(g().buildRlsSql('t', acc({}, ['ownerId'])), 't_insert')).toBe(`FOR INSERT WITH CHECK (${ADMIN})`);
    expect(policy(g().buildRlsSql('t', acc({ create: 'user' })), 't_insert')).toBe('FOR INSERT WITH CHECK (auth.uid() IS NOT NULL)');
  });

  it('below admin without owners: admins only (fail closed)', () => {
    const sql = g().buildRlsSql('t', acc({ update: 'user' }));
    expect(policy(sql, 't_update')).toContain(`((auth.uid() IS NOT NULL) AND false) OR ${ADMIN}`);
  });

  it('every policy is claimed, then created and marked dndev:policy', () => {
    const sql = g().buildRlsSql('t', acc({ update: 'user' }, ['createdById']));
    for (const op of ['select', 'insert', 'update', 'delete']) {
      expect(sql).toContain(`SELECT public.dndev_claim_policy('"t"'::regclass, 't_${op}', '${op.toUpperCase()}', '`);
      expect(sql).toContain(`COMMENT ON POLICY "t_${op}" ON "t" IS 'dndev:policy';`);
    }
    expect(sql.indexOf('dndev_claim_policy')).toBeLessThan(sql.indexOf('DROP POLICY'));
  });

  it('claim shapes: the current policy and the forms written before the marker', () => {
    const sql = g().buildRlsSql('t', acc({ read: 'admin', update: 'user' }, ['createdById']));
    const shapes = (name: string) =>
      JSON.parse(
        new RegExp(`dndev_claim_policy\\('"t"'::regclass, '${name}', '[A-Z]+', '(.*)'::jsonb\\);`)
          .exec(sql)![1]!
          .replace(/''/g, "'")
      ) as unknown[];
    // select: with the owner read, and without it (generated before owners read their rows)
    expect(shapes('t_select').slice(0, 2)).toEqual([{ using: `(${ADMIN}) OR ${OWNER}` }, { using: ADMIN }]);
    // update: owner-checked, and the role-only USING of earlier versions
    expect(shapes('t_update').slice(0, 2)).toEqual([
      { using: `((auth.uid() IS NOT NULL) AND ${OWNER}) OR ${ADMIN}`, check: `((auth.uid() IS NOT NULL) AND ${OWNER}) OR ${ADMIN}` },
      { using: 'auth.uid() IS NOT NULL' },
    ]);
    expect(shapes('t_insert')[0]).toEqual({ check: ADMIN });
    // the policy generated while the operation had another role: the framework's own
    for (const check of ['true', 'auth.uid() IS NOT NULL', SUPER]) expect(shapes('t_insert')).toContainEqual({ check });
    const ownerOnCreate = '(created_by_id IS NULL OR created_by_id::text = (SELECT auth.uid()::text))';
    expect(shapes('t_insert')).toContainEqual({ check: `(${ownerOnCreate} OR ${ADMIN})` });
    expect(shapes('t_insert')).toContainEqual({ check: `((auth.uid() IS NOT NULL) AND ${ownerOnCreate}) OR ${ADMIN}` });
    expect(shapes('t_update')).toContainEqual({ using: ADMIN, check: ADMIN });
    expect(shapes('t_update')).toContainEqual({ using: `(${OWNER} OR ${ADMIN})`, check: `(${OWNER} OR ${ADMIN})` });
    expect(shapes('t_select')).toContainEqual({ using: `(status NOT IN ('draft', 'deleted') OR ${ADMIN})` });
  });

  it('claim function: marker test, probe comparison, exception naming table, policy and the restrictive fix', () => {
    const sql = claimPolicyFunctionSql();
    expect(sql).toContain("IF NOT FOUND OR existing.note LIKE 'dndev:%' THEN");
    expect(sql).toContain("existing.polpermissive AND existing.polroles = '{0}'::oid[]");
    expect(sql).toContain('pg_catalog.pg_get_expr(p.polqual, p.polrelid)');
    expect(sql).toContain("RAISE EXCEPTION 'dndev: table % has a policy % that the framework did not write");
    // the fix, written from the live policy: drop it, create it AS RESTRICTIVE under its own name
    expect(sql).toContain("'DROP POLICY %I ON %s; CREATE POLICY %I ON %s AS RESTRICTIVE FOR %s TO %s%s%s;'");
    expect(sql).toContain("left(policy_name, 56) || '_custom'");
    expect(sql).not.toContain('RENAME TO');
  });
});

describe('editable guard (descriptor edit rules)', () => {
  it('one trigger per table with the rules of the columns some role below admin may not write', () => {
    const descriptor = core.describeEntity(contractNoteEntity);
    const sql = g().buildEditableGuardSql(contractNoteEntity, descriptor, accessNames(core));
    expect(sql).toContain('DROP TRIGGER IF EXISTS contract_notes_editable_guard ON "contract_notes";');
    expect(sql).toContain('CREATE TRIGGER contract_notes_editable_guard\n  BEFORE INSERT OR UPDATE ON "contract_notes"');
    const rules = JSON.parse(/dndev_editable_guard\('(.*)'\);/.exec(sql)![1]!.replace(/''/g, "'")) as unknown[];
    expect(rules).toEqual([
      { column: 'user_note', create: [1, 'user'], edit: [1, 'user'] },
      { column: 'admin_note', create: [2, 'admin'], edit: [2, 'admin'] },
      { column: 'super_note', create: [3, 'super'], edit: [3, 'super'] },
      { column: 'create_only', create: [0, 'guest'], edit: [null, 'create-only'] },
      { column: 'program', create: [null, 'program'], edit: [null, 'program'] },
      { column: 'derived', create: [0, 'guest'], edit: [1, 'user'] },
      { column: 'tech_note', create: [null, 'technical'], edit: [null, 'technical'] },
      { column: 'hidden_note', create: [null, 'never'], edit: [null, 'never'] },
      { column: 'title', create: [2, 'admin'], edit: [2, 'admin'] },
      { column: 'title_i18n', create: [2, 'admin'], edit: [2, 'admin'], empty: {} },
      // the declared status rule: a removal is the delete rule's
      { column: 'status', create: [2, 'admin'], edit: [2, 'admin'], removed: 'deleted' },
    ]);
    // access.delete = access.update: no removal argument
    expect(sql).toContain("EXECUTE PROCEDURE public.dndev_editable_guard('[");
    expect(sql).not.toMatch(/dndev_editable_guard\('.*', '/);
  });

  it('access.delete above access.update: a removal argument asks for the delete role', () => {
    const sql = g().buildEditableGuardSql(ownedTaskEntity, core.describeEntity(ownedTaskEntity), accessNames(core));
    expect(sql).toContain('-- Editable guard for owned_tasks: status, removal (access.delete=admin)');
    expect(sql).toContain(`, '{"status":"deleted","need":[2,"admin"]}');`);
  });

  it('no restricted column: the trigger is dropped only', () => {
    const fields = { body: { name: 'body', label: 'body', type: 'text', visibility: 'guest' } };
    const descriptor = {
      name: 'Open',
      collection: 'opens',
      fields: { body: { editRule: { create: { role: 'guest' }, edit: { role: 'guest' } } } },
      access: { roles: { update: 'admin', delete: 'admin' }, owners: [], rowAuth: null, checked: ['body'] },
    };
    expect(g().buildEditableGuardSql({ name: 'Open', collection: 'opens', fields }, descriptor, accessNames(core))).toBe(
      'DROP TRIGGER IF EXISTS opens_editable_guard ON "opens";'
    );
  });

  it('guard function: anon / authenticated only, role levels, admin through locks, SQLSTATE of @donotdev/core', async () => {
    const sql = editableGuardFunctionSql(accessNames(core));
    expect(sql).toContain("IF current_user NOT IN ('anon', 'authenticated') THEN");
    expect(sql).toContain(
      "caller := coalesce(CASE public.dndev_user_role() WHEN 'guest' THEN 0 WHEN 'user' THEN 1 WHEN 'admin' THEN 2 WHEN 'super' THEN 3 END, -1);"
    );
    expect(sql).toContain('CONTINUE WHEN caller >= 2;');
    expect(sql).toContain("RAISE EXCEPTION '%_%_not_editable: role % may not write % on % (rule: %)'");
    const mod = (await import(
      pathToFileURL(createRequire(import.meta.filename).resolve('@donotdev/core/server')).href
    )) as { EDITABLE_GUARD_SQLSTATE: string };
    expect(EDITABLE_GUARD_SQLSTATE).toBe(mod.EDITABLE_GUARD_SQLSTATE);
    expect(sql).toContain(`USING ERRCODE = '${mod.EDITABLE_GUARD_SQLSTATE}'`);
  });

  it('an edit rule role outside the hierarchy fails the generation', () => {
    const descriptor = {
      name: 'Odd',
      collection: 'odds',
      fields: { body: { editRule: { create: { role: 'coach' }, edit: { role: 'coach' } } } },
      access: { roles: { update: 'admin', delete: 'admin' }, owners: [], rowAuth: null, checked: ['body'] },
    };
    expect(() => g().buildEditableGuardSql({ name: 'Odd', collection: 'odds' }, descriptor, accessNames(core))).toThrow(
      "Odd.body: editable role 'coach' is not a role of the hierarchy"
    );
  });
});

describe('row access rule functions (role, tier, rule check)', () => {
  it('framework names by default: guest, user, free', () => {
    const sql = rowAuthFunctionsSql(accessNames(core));
    expect(sql).toContain('CREATE OR REPLACE FUNCTION public.dndev_user_role()');
    expect(sql).toContain("WHEN auth.uid() IS NULL THEN 'guest'");
    expect(sql).toContain("coalesce(nullif(auth.jwt() -> 'app_metadata' ->> 'role', ''), 'user')");
    expect(sql).toContain('CREATE OR REPLACE FUNCTION public.dndev_subscription_tier()');
    expect(sql).toContain("WHEN auth.uid() IS NULL OR s IS NULL OR jsonb_typeof(s) = 'null' THEN 'free'");
    expect(sql).toContain("FROM (SELECT auth.jwt() -> 'app_metadata' -> 'subscription' AS s) AS claims");
    // ISO timestamps checked with the translated valibot regex (no \d: locale-free classes)
    expect(sql).toContain("(s ->> 'updatedAt') ~ '^[0-9]{4}-(?:0[1-9]|1[0-2])-");
    expect(sql).not.toContain('SECURITY DEFINER');
  });

  it('rule check: can.navigate semantics, levels of hasRoleAccess and COMMON_TIER_CONFIGS', () => {
    const sql = rowAuthFunctionsSql(accessNames(core));
    const ROLES = "WHEN 'guest' THEN 0 WHEN 'user' THEN 1 WHEN 'admin' THEN 2 WHEN 'super' THEN 3 END";
    const TIERS = "WHEN 'free' THEN 0 WHEN 'pro' THEN 1 WHEN 'ai' THEN 2 END";
    expect(sql).toContain(
      'CREATE OR REPLACE FUNCTION public.dndev_passes_auth(rule_required boolean, rule_role text, rule_tier text)'
    );
    expect(sql).toContain('rule_required IS NOT NULL');
    expect(sql).toContain('AND (NOT rule_required OR auth.uid() IS NOT NULL)');
    expect(sql).toContain(
      `AND (rule_role IS NULL OR (auth.uid() IS NOT NULL\n      AND CASE public.dndev_user_role() ${ROLES} >= CASE rule_role ${ROLES}))`
    );
    expect(sql).toContain(
      `OR CASE public.dndev_subscription_tier() ${TIERS} >= CASE rule_tier ${TIERS}),\n    false)`
    );
  });

  it('app-renamed roles and tiers: the names as the app resolves them when the SQL is built', async () => {
    // The same @donotdev/core module the generator loaded (live USER_ROLES / SUBSCRIPTION_TIERS)
    const url = pathToFileURL(createRequire(import.meta.filename).resolve('@donotdev/core/server')).href;
    const mod = (await import(url)) as {
      overrideUserRoles(roles: Record<string, string>): void;
      overrideSubscriptionTiers(tiers: Record<string, string>): void;
    };
    const roles = { ...core.userRoles };
    const tiers = { ...core.subscriptionTiers };
    try {
      mod.overrideUserRoles({ GUEST: 'visitor', USER: 'member' });
      mod.overrideSubscriptionTiers({ FREE: 'basic' });
      const sql = rowAuthFunctionsSql(accessNames(core));
      expect(sql).toContain("WHEN auth.uid() IS NULL THEN 'visitor'");
      expect(sql).toContain("->> 'role', ''), 'member')");
      expect(sql).toContain("THEN 'basic'");
      expect(sql).toContain("WHEN 'visitor' THEN 0 WHEN 'member' THEN 1 WHEN 'admin' THEN 2");
      expect(sql).not.toMatch(/'guest'/);
    } finally {
      mod.overrideUserRoles(roles);
      mod.overrideSubscriptionTiers(tiers);
    }
  });

  it('quotes names and fails loud on a missing one', () => {
    const fake = {
      ...core,
      userRoles: { GUEST: "o'guest", USER: 'user', ADMIN: 'admin', SUPER: 'super' },
      subscriptionTiers: { FREE: 'free' },
    };
    expect(rowAuthFunctionsSql(accessNames(fake))).toContain("THEN 'o''guest'");
    expect(() => accessNames({ ...core, subscriptionTiers: { PRO: 'pro' } })).toThrow(/SUBSCRIPTION_TIERS\.FREE/);
    expect(() => accessNames({ ...core, userRoles: { GUEST: 'guest', USER: 'user' } })).toThrow(/ADMIN/);
  });
});

describe('guest insert privileges', () => {
  it('guest create: anon inserts the id and the writable columns only', () => {
    expect(g().buildAnonInsertGrantsSql(guestSubmissionEntity, core)).toBe(
      [
        '-- Guest inserts for guest_submissions: anon writes the id and the writable columns (RLS decides the rows)',
        'REVOKE INSERT ON "guest_submissions" FROM anon;',
        // `reference` is generated (write never); created_* / updated_* stamped by the audit trigger
        'GRANT INSERT (id, email, message, message_i18n, status) ON "guest_submissions" TO anon;',
      ].join('\n')
    );
  });

  it('no guest create: anon inserts nothing', () => {
    expect(g().buildAnonInsertGrantsSql(brandEntity, core)).toBe(
      ['-- Guest inserts for brands: none (access.create=admin)', 'REVOKE INSERT ON "brands" FROM anon;'].join('\n')
    );
  });
});

describe('create rate limit', () => {
  it('trigger per table with max and window', () => {
    expect(g().buildRateLimitTriggerSql(guestSubmissionEntity)).toBe(
      [
        '-- Create rate limit for guest_submissions: 3 rows per caller per 60 s',
        'DROP TRIGGER IF EXISTS guest_submissions_create_rate_limit ON "guest_submissions";',
        'CREATE TRIGGER guest_submissions_create_rate_limit',
        '  BEFORE INSERT ON "guest_submissions"',
        '  FOR EACH ROW',
        "  EXECUTE PROCEDURE public.dndev_create_rate_limit('3', '60');",
      ].join('\n')
    );
  });

  it('no limit: the framework trigger is dropped (a removed limit leaves the database)', () => {
    expect(g().buildRateLimitTriggerSql(brandEntity)).toBe(
      'DROP TRIGGER IF EXISTS brands_create_rate_limit ON "brands";'
    );
  });

  it('refuses a limit that is not positive integers', () => {
    expect(() =>
      g().buildRateLimitTriggerSql({ name: 'X', collection: 'x', rateLimit: { create: { max: 0, windowSeconds: 60 } } })
    ).toThrow(/rateLimit\.create\.max/);
  });

  it('function: framework counter, key per login else client IP, PT429, server roles exempt', () => {
    const sql = createRateLimitFunctionSql();
    expect(sql).toContain('CREATE OR REPLACE FUNCTION public.dndev_create_rate_limit()');
    expect(sql).toMatch(/LANGUAGE plpgsql\nSECURITY DEFINER\nSET search_path = ''/);
    expect(sql).toContain("IF coalesce(current_setting('role', true), 'none') NOT IN ('anon', 'authenticated') THEN");
    expect(sql).toContain("forwarded := string_to_array(headers ->> 'x-forwarded-for', ',');");
    expect(sql).toContain("client_ip := nullif(btrim(forwarded[cardinality(forwarded)]), '');");
    expect(sql).toContain("client_ip := nullif(btrim(headers ->> 'cf-connecting-ip'), '');");
    expect(sql).toContain(
      "TG_TABLE_NAME || ':create:' || CASE WHEN caller IS NOT NULL THEN 'uid:' || caller::text ELSE 'ip:' || client_ip END"
    );
    expect(sql).toContain('public.rate_limit_check(');
    // rate_limit_check lets p_max_attempts calls through and a refused insert rolls its count back
    expect(sql).toContain('TG_ARGV[0]::int,');
    expect(sql).toContain("USING ERRCODE = 'PT429'");
    expect(sql).toContain("'%_create_rate_limited: at most % creates per % seconds'");
  });
});

describe('server-only access level', () => {
  it('every operation server-only: RLS on, the policies claimed and dropped, none created', () => {
    const sql = g().buildRlsSql('t', acc({ create: 'server', read: 'server', update: 'server', delete: 'server' }));
    expect(sql).toContain('ALTER TABLE "t" ENABLE ROW LEVEL SECURITY;');
    expect(sql).toContain('DROP POLICY IF EXISTS "t_select" ON "t";');
    expect(sql).toContain('DROP POLICY IF EXISTS "t_delete" ON "t";');
    expect(sql).not.toContain('CREATE POLICY');
  });

  it('one operation server-only: only its policy is left out', () => {
    const sql = g().buildRlsSql('t', acc({ read: 'admin', create: 'server' }));
    expect(sql).toContain('CREATE POLICY "t_select"');
    expect(sql).toContain('CREATE POLICY "t_update"');
    expect(sql).not.toContain('CREATE POLICY "t_insert"');
  });
});
