// packages/providers/supabase/src/enforcement/index.ts

/**
 * @fileoverview Supabase enforcement (`@donotdev/supabase/enforcement`)
 * @description The Postgres enforcement of the rules `@donotdev/core` defines, behind the
 * framework's `EnforcementProvider` contract (`packages/core/types/src/providers/enforcement.ts`):
 * the entity SQL (tables, columns, CHECKs, unique indexes, RLS policies with the `dndev:`
 * marker and claim, `anon` grants, triggers, the editable guard, create rate limits, storage
 * rules; `./sql-generator.ts`) as migrations of the app (`<app>/supabase/migrations`), and its
 * apply on a deploy (one transaction, then the report of hand-written storage policies).
 *
 * Build entry, framework tooling only (`dn generate sql`, `dn deploy`, `dn setup supabase`):
 * never re-exported by the browser root (`@donotdev/supabase`) or the runtime server entry
 * (`@donotdev/supabase/server`), so no client or Edge bundle ships a Postgres generator. It
 * imports nothing at runtime but Node built-ins and its own files: the CLI bundle inlines it.
 *
 * @version 0.1.0
 * @since 0.3.9
 * @author AMBROISE PARK Consulting
 */

import { join } from 'node:path';

import type {
  EnforcementArtifact,
  EnforcementBuildInput,
  EnforcementProvider,
} from '@donotdev/core/server';

import { ENFORCEMENT_ERROR_CODES, EnforcementError } from './errors';
import { appDirOfMigrations, nextMigrationVersion, resolveMigrationsDir } from './migrations';
import { SqlGenerator, selectEntities } from './sql-generator';
import {
  HAND_WRITTEN_STORAGE_POLICIES_SQL,
  STORAGE_RULES_HEADER,
  handWrittenStoragePolicyWarning,
  type HandWrittenStoragePolicy,
} from './storageSql';

export { EnforcementError, ENFORCEMENT_ERROR_CODES } from './errors';
export type { EnforcementErrorCode } from './errors';
export { appDirOfMigrations, nextMigrationVersion, resolveMigrationsDir } from './migrations';

/**
 * Transport to the Supabase project's database for {@link supabaseEnforcement}'s apply,
 * handed over by the caller (`dn deploy`: the Management API, its token, the dry run).
 *
 * @version 0.1.0
 * @since 0.3.9
 */
export interface SupabaseEnforcementTarget {
  /**
   * Run one script that changes the database (one request); a rehearsal logs it instead.
   *
   * @param sql - The script
   * @param what - What it is, one line (`entity SQL, one transaction (1673 lines)`)
   * @throws When the database refuses it
   */
  run(sql: string, what: string): Promise<void>;
  /** Read query on the live database (never called in a rehearsal) */
  query<Row>(sql: string): Promise<Row[]>;
}

/**
 * Longest wait of the entity SQL apply for a lock (`SET LOCAL lock_timeout`, head of the
 * transaction). The apply drops and creates policies, triggers and grants: it takes
 * `ACCESS EXCLUSIVE` on every entity table (and `storage.objects` with storage rules) until
 * `COMMIT`. Waiting behind a long query, it would make every other query on that table queue
 * behind it; past this wait it fails instead (rolled back, deploy stopped, naming the
 * timeout): deploy again once the table is free.
 *
 * @version 0.1.0
 * @since 0.3.16
 */
export const ENTITY_SQL_LOCK_TIMEOUT = '5s';

/** Kind of every artifact of {@link supabaseEnforcement}: a migration file. */
const MIGRATION = 'migration';

/** Versions of the migrations one build names: after the folder's latest and after the build's own. */
function migrationVersions(outDir: string): () => string {
  let last = 0n;
  return () => {
    let version = BigInt(nextMigrationVersion(outDir));
    if (version <= last) version = last + 1n;
    last = version;
    return String(version);
  };
}

/**
 * Supabase enforcement provider.
 *
 * - `locate`: `<app>/supabase/migrations`; without `appDir` / `outDir`, the Supabase app of
 *   `cwd` (`resolveMigrationsDir`: nearest `supabase/config.toml` up, or the only app under
 *   `apps/` with one; throws otherwise). The app folder of an `outDir` is the folder above its
 *   `supabase/migrations`.
 * - `build`: one migration `<version>_entity_tables.sql` with every entity (`wholeSql`), or with
 *   `only` one `<version>_<first>[_and_more].sql` holding those collections, or with `perEntity`
 *   one `<version>_<collection>.sql` per entity. Versions: now, or after the folder's latest
 *   (`nextMigrationVersion`), strictly increasing within a build. No entity: no artifact (the
 *   rules are not loaded).
 * - `apply`: every artifact in one transaction (`BEGIN; … COMMIT;` through `target.run`): what
 *   the entities declare is what the database enforces; a refusal rolls it all back and
 *   throws. A lock not granted within {@link ENTITY_SQL_LOCK_TIMEOUT} (a busy table) is a
 *   refusal too, so a deploy never stalls production queries behind its locks. With storage rules, then reports each hand-written storage.objects policy on a
 *   generated bucket (`target.query`, skipped in a dry run).
 *
 * @version 0.1.0
 * @since 0.3.9
 */
export const supabaseEnforcement: EnforcementProvider<SupabaseEnforcementTarget> = {
  backend: 'supabase',

  locate({ cwd, appDir, outDir }) {
    if (appDir) return { appDir, outDir: outDir ?? join(appDir, 'supabase', 'migrations') };
    const dir = outDir ?? resolveMigrationsDir(cwd);
    return { appDir: appDirOfMigrations(dir), outDir: dir };
  },

  async build({
    outDir,
    source,
    only,
    perEntity,
    report,
  }: EnforcementBuildInput): Promise<EnforcementArtifact[]> {
    const generator = new SqlGenerator(report);
    const nextVersion = migrationVersions(outDir);
    const entities = await source.entities();
    const selectOnly = only && only.length > 0 ? only : undefined;

    if (perEntity && !selectOnly) {
      if (entities.length === 0) return [];
      const core = await source.rules();
      const all = entities.map((e) => e.entity);
      return entities.map(({ entity, source: from }) => {
        const content = generator.entityMigrationSql(entity, from, core, all);
        return {
          kind: MIGRATION,
          path: join(outDir, `${nextVersion()}_${entity.collection}.sql`),
          content,
        };
      });
    }

    const { all, selected } = selectEntities(
      entities.map((e) => e.entity),
      selectOnly
    );
    if (selected.length === 0) return [];
    const core = await source.rules();
    const content = generator.wholeSql(all, selected, core, selectOnly);
    const name = selectOnly
      ? `${selectOnly[0]}${selectOnly.length > 1 ? '_and_more' : ''}`
      : 'entity_tables';
    return [{ kind: MIGRATION, path: join(outDir, `${nextVersion()}_${name}.sql`), content }];
  },

  async apply(artifacts, target, { dryRun, report }) {
    if (artifacts.length === 0) return;
    const sql = artifacts.map((artifact) => artifact.content).join('\n');
    try {
      await target.run(
        `BEGIN;\nSET LOCAL lock_timeout = '${ENTITY_SQL_LOCK_TIMEOUT}';\n${sql}\nCOMMIT;`,
        `entity SQL, one transaction (${sql.split('\n').length} lines)`
      );
    } catch (error) {
      const message = error instanceof Error ? error.message : String(error);
      const busy = message.includes('lock timeout')
        ? ` A table was busy: the apply waits at most ${ENTITY_SQL_LOCK_TIMEOUT} for a lock (lock_timeout) so production queries never queue behind it. Deploy again once the long query or transaction on that table has ended.`
        : '';
      throw new EnforcementError(
        `The database refused the entity SQL (rolled back, deploy stopped): ${message}${busy}`,
        ENFORCEMENT_ERROR_CODES.DEPLOYMENT_FAILED
      );
    }
    if (dryRun || !sql.includes(STORAGE_RULES_HEADER)) return;
    // Hand-written storage policies on the generated buckets stay: reported, never dropped
    const handWritten = await target.query<HandWrittenStoragePolicy>(HAND_WRITTEN_STORAGE_POLICIES_SQL);
    for (const row of handWritten) report.warn(handWrittenStoragePolicyWarning(row));
  },
};
