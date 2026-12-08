// packages/providers/supabase/src/enforcement/__tests__/sql-generator.migrations.test.ts
// Supabase app layout: the migrations folder of the app a command runs for, the version of a
// new migration, the app folder of a migrations folder.

import { existsSync } from 'node:fs';
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import { appDirOfMigrations, nextMigrationVersion, resolveMigrationsDir } from '../migrations';

let sandbox: string;
beforeEach(async () => {
  sandbox = await mkdtemp(join(tmpdir(), 'dndev-migrations-'));
});
afterEach(async () => {
  await rm(sandbox, { recursive: true });
});

/** An app folder with `supabase/config.toml` (and `supabase/migrations` when `migrations`). */
async function makeApp(dir: string, migrations = true): Promise<string> {
  await mkdir(join(dir, 'supabase'), { recursive: true });
  await writeFile(join(dir, 'supabase', 'config.toml'), 'project_id = "app"\n');
  if (migrations) await mkdir(join(dir, 'supabase', 'migrations'), { recursive: true });
  return join(dir, 'supabase', 'migrations');
}

describe('resolveMigrationsDir', () => {
  it('app folder, or a folder below it: the app supabase/migrations', async () => {
    const root = join(sandbox, 'repo');
    const migrations = await makeApp(join(root, 'apps', 'admin'));
    await mkdir(join(root, 'apps', 'admin', 'src'), { recursive: true });
    expect(resolveMigrationsDir(join(root, 'apps', 'admin'))).toBe(migrations);
    expect(resolveMigrationsDir(join(root, 'apps', 'admin', 'src'))).toBe(migrations);
  });

  it('project root with one Supabase app: that app, never a root supabase folder', async () => {
    const root = join(sandbox, 'repo');
    const migrations = await makeApp(join(root, 'apps', 'admin'));
    await mkdir(join(root, 'apps', 'site'), { recursive: true });
    // A stray supabase folder at the root (no config.toml) is not an app.
    await mkdir(join(root, 'supabase', 'migrations'), { recursive: true });
    expect(resolveMigrationsDir(root)).toBe(migrations);
  });

  it('single-app project root', async () => {
    const root = join(sandbox, 'single');
    const migrations = await makeApp(root);
    expect(resolveMigrationsDir(root)).toBe(migrations);
  });

  it('fails loud with several apps or none, and creates nothing', async () => {
    const root = join(sandbox, 'repo');
    await makeApp(join(root, 'apps', 'admin'));
    await makeApp(join(root, 'apps', 'shop'));
    expect(() => resolveMigrationsDir(root)).toThrow(/Several Supabase apps.*admin, shop/);

    const empty = join(sandbox, 'empty', 'apps', 'web');
    await mkdir(empty, { recursive: true });
    expect(() => resolveMigrationsDir(empty)).toThrow(/No Supabase app/);
    expect(() => resolveMigrationsDir(join(sandbox, 'empty'))).toThrow(/No Supabase app/);
    expect(existsSync(join(sandbox, 'empty', 'supabase'))).toBe(false);
    expect(existsSync(join(root, 'supabase'))).toBe(false);
  });
});

describe('nextMigrationVersion', () => {
  const now = new Date(2026, 10, 30, 16, 5, 9);

  it('the current timestamp for a missing, empty or older folder', async () => {
    const dir = join(sandbox, 'migrations');
    expect(nextMigrationVersion(dir, now)).toBe('20261130160509');
    await mkdir(dir);
    expect(nextMigrationVersion(dir, now)).toBe('20261130160509');
    await writeFile(join(dir, '20200101000000_old.sql'), '');
    await writeFile(join(dir, 'notes.txt'), '');
    expect(nextMigrationVersion(dir, now)).toBe('20261130160509');
  });

  it('latest existing version + 1 when it is not before now (versions ahead of the clock)', async () => {
    const dir = join(sandbox, 'migrations');
    await mkdir(dir);
    await writeFile(join(dir, '99991231000012_late.sql'), '');
    await writeFile(join(dir, '99991231000003_late.sql'), '');
    expect(nextMigrationVersion(dir, now)).toBe('99991231000013');
    await writeFile(join(dir, '20261130160509_same_second.sql'), '');
    expect(nextMigrationVersion(dir, new Date(2026, 10, 30, 16, 5, 9))).toBe('99991231000013');
  });
});

describe('appDirOfMigrations', () => {
  it('app folder of a migrations folder', () => {
    expect(appDirOfMigrations('/w/apps/shop/supabase/migrations')).toBe('/w/apps/shop');
    expect(appDirOfMigrations('/w/apps/shop/supabase/migrations/')).toBe('/w/apps/shop');
    expect(appDirOfMigrations('/w/out')).toBeUndefined();
  });
});
