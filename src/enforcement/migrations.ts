// packages/providers/supabase/src/enforcement/migrations.ts

/**
 * @fileoverview Supabase app layout of the enforcement artifacts
 * @description Where a Supabase app keeps its migrations (`<app>/supabase/migrations`, the app
 * being the folder with `supabase/config.toml`) and how a new migration is versioned. Used by
 * `supabaseEnforcement.locate` / `build` (`./index.ts`). Moved from
 * `packages/tooling/src/generators/sql-generator.ts` and `frameworkEntities.ts`.
 *
 * @version 0.1.0
 * @since 0.3.9
 * @author AMBROISE PARK Consulting
 */

import { existsSync, readdirSync, statSync } from 'node:fs';
import { dirname, join } from 'node:path';

import { ENFORCEMENT_ERROR_CODES, EnforcementError } from './errors';

/** Migration timestamp `YYYYMMDDHHMMSS` (local time). */
function migrationStamp(now: Date = new Date()): string {
  return (
    now.getFullYear() +
    String(now.getMonth() + 1).padStart(2, '0') +
    String(now.getDate()).padStart(2, '0') +
    String(now.getHours()).padStart(2, '0') +
    String(now.getMinutes()).padStart(2, '0') +
    String(now.getSeconds()).padStart(2, '0')
  );
}

/** True when `path` exists. */
const exists = (path: string): boolean => existsSync(path);

/** A Supabase app folder: it holds `supabase/config.toml`. */
const isSupabaseApp = (dir: string): boolean => exists(join(dir, 'supabase', 'config.toml'));

/**
 * Migrations folder of the Supabase app a command runs for: `supabase/migrations` of the nearest
 * folder at or above `startDir` that holds `supabase/config.toml` (the app folder, or a
 * single-app project root). From a project root with `apps/`, the one app that has a
 * `supabase/config.toml`. Never creates anything.
 *
 * @param startDir - Folder the command runs from (the shell's cwd)
 * @returns Absolute `<app>/supabase/migrations`
 * @throws {EnforcementError} No Supabase app found, or several apps (run from the app folder or pass `--output-dir`)
 *
 * @version 0.1.0
 * @since 0.3.9
 * @author AMBROISE PARK Consulting
 */
export function resolveMigrationsDir(startDir: string): string {
  let dir = join(startDir);
  for (;;) {
    if (isSupabaseApp(dir)) return join(dir, 'supabase', 'migrations');
    const appsDir = join(dir, 'apps');
    if (exists(appsDir)) {
      const apps = readdirSync(appsDir, { withFileTypes: true })
        .filter((entry) => entry.isDirectory() && isSupabaseApp(join(appsDir, entry.name)))
        .map((entry) => entry.name)
        .sort();
      if (apps.length === 1) return join(appsDir, apps[0]!, 'supabase', 'migrations');
      throw new EnforcementError(
        apps.length === 0
          ? `No Supabase app (apps/<app>/supabase/config.toml) under ${dir}. Run from an app folder or pass --output-dir.`
          : `Several Supabase apps under ${dir}: ${apps.join(', ')}. Run from the app folder or pass --output-dir.`,
        ENFORCEMENT_ERROR_CODES.GENERATION_ERROR
      );
    }
    const parent = dirname(dir);
    if (parent === dir) break;
    dir = parent;
  }
  throw new EnforcementError(
    `No Supabase app found from ${startDir} (no supabase/config.toml in it or above). Run from the app folder or pass --output-dir.`,
    ENFORCEMENT_ERROR_CODES.GENERATION_ERROR
  );
}

/**
 * Version of the next migration in `dir`: the current timestamp, or the latest existing version
 * + 1 when that is later (an app whose versions run ahead of the clock), so the new file always
 * sorts last and `supabase db push` accepts it.
 *
 * @param dir - Migrations folder (may not exist yet)
 * @param now - Current time (tests)
 * @returns 14-digit version, as a string
 *
 * @version 0.1.0
 * @since 0.3.9
 * @author AMBROISE PARK Consulting
 */
export function nextMigrationVersion(dir: string, now: Date = new Date()): string {
  let latest = BigInt(migrationStamp(now));
  if (exists(dir) && statSync(dir).isDirectory()) {
    for (const file of readdirSync(dir)) {
      const version = /^(\d+)_.*\.sql$/.exec(file)?.[1];
      if (version && BigInt(version) >= latest) latest = BigInt(version) + 1n;
    }
  }
  return String(latest);
}

/**
 * App folder of a migrations folder `<app>/supabase/migrations`, else undefined.
 *
 * @param migrationsDir - Migrations folder
 * @returns The app folder, or undefined when the path is not `…/supabase/migrations`
 *
 * @version 0.1.0
 * @since 0.3.9
 * @author AMBROISE PARK Consulting
 */
export function appDirOfMigrations(migrationsDir: string): string | undefined {
  const parts = migrationsDir.replace(/\\/g, '/').replace(/\/+$/, '').split('/');
  if (parts.length < 3 || parts.at(-1) !== 'migrations' || parts.at(-2) !== 'supabase') {
    return undefined;
  }
  return parts.slice(0, -2).join('/') || '/';
}
