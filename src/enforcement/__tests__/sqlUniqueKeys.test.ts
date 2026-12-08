// packages/providers/supabase/src/enforcement/__tests__/sqlUniqueKeys.test.ts
// `uniqueKeys` → unique indexes with the CRUD functions' semantics (case-insensitive text, empty
// values unchecked, soft-deleted rows out, app statuses counted, drafts out with skipForDrafts),
// re-runnable and convergent; existing duplicates fail the migration. Database behaviour:
// db/access.test.sql (run.sh).

import { beforeAll, describe, expect, it } from 'vitest';

import { testReport, testRules } from './testRules';
import type { EnforcementRules } from '@donotdev/core/server';
import { SqlGenerator } from '../sql-generator';
import { uniqueIndexesOf, uniqueIndexesSql } from '../sqlUniqueKeys';
import { brandEntity, uniqueCodeEntity } from '@dndev/test-entities';

let core: EnforcementRules;
beforeAll(async () => {
  core = testRules();
});

const indexes = (entity: Record<string, unknown> & { collection: string }) =>
  uniqueIndexesOf(entity, core.describeEntity(entity), core.removedStatus);

describe('uniqueIndexesOf', () => {
  it('one index per entry: text lower-cased and non-empty, other kinds as is, deleted rows out, drafts out on skipForDrafts', () => {
    expect(indexes(uniqueCodeEntity).map(({ name, definition, fields }) => ({ name, definition, fields }))).toEqual([
      { name: 'unique_codes_code_unique', definition: "(lower(code)) WHERE code <> '' AND status <> 'deleted'", fields: ['code'] },
      { name: 'unique_codes_group_id_rank_unique', definition: "(group_id, rank) WHERE status <> 'deleted'", fields: ['groupId', 'rank'] },
      {
        name: 'unique_codes_slug_unique',
        definition: "(lower(slug)) WHERE slug <> '' AND status NOT IN ('deleted', 'draft')",
        fields: ['slug'],
      },
    ]);
  });

  it('a SELECT listing the duplicates that block each index', () => {
    expect(indexes(uniqueCodeEntity)[1]!.duplicatesQuery).toBe(
      `SELECT group_id, rank, count(*) AS row_count, array_agg(id) AS ids FROM public."unique_codes" WHERE status <> 'deleted' GROUP BY group_id, rank HAVING count(*) > 1;`
    );
  });

  it('no uniqueKeys: no index', () => {
    expect(indexes(brandEntity)).toEqual([]);
  });

  it('names past 63 characters: shortened with a stable hash', () => {
    const entity = { ...uniqueCodeEntity, collection: 'a_rather_long_collection_name_for_unique_keys', uniqueKeys: [{ fields: ['groupId', 'rank'] }] };
    const [first] = indexes(entity);
    expect(first!.name).toHaveLength(63);
    expect(first!.name).toMatch(/^a_rather_long_collection_name_for_unique_keys_group_id_[0-9a-f]{8}$/);
    expect(indexes(entity)[0]!.name).toBe(first!.name);
  });

  it('fails loud on a field the entity does not have', () => {
    expect(() => indexes({ ...uniqueCodeEntity, uniqueKeys: [{ fields: ['ghost'] }] })).toThrow(
      "uniqueKeys field 'ghost' is not a field of the entity"
    );
  });
});

describe('uniqueIndexesSql', () => {
  let sql = '';
  beforeAll(() => {
    sql = uniqueIndexesSql('unique_codes', indexes(uniqueCodeEntity));
  });

  it('creates each index if missing, comments it with its definition', () => {
    expect(sql).toContain(
      `CREATE UNIQUE INDEX IF NOT EXISTS unique_codes_code_unique ON public."unique_codes" (lower(code)) WHERE code <> '' AND status <> 'deleted';`
    );
    expect(sql).toContain(
      `COMMENT ON INDEX public.unique_codes_code_unique IS 'dndev:unique:(lower(code)) WHERE code <> '''' AND status <> ''deleted''';`
    );
    expect(sql).toContain(
      `CREATE UNIQUE INDEX IF NOT EXISTS unique_codes_group_id_rank_unique ON public."unique_codes" (group_id, rank) WHERE status <> 'deleted';`
    );
  });

  it('rebuilds a framework index whose definition changed, leaves a hand-made one', () => {
    expect(sql).toContain("ELSIF existing NOT LIKE 'dndev:unique:%' THEN");
    expect(sql).toContain('left as is');
    expect(sql).toContain("EXECUTE 'DROP INDEX public.unique_codes_code_unique';");
  });

  it('existing duplicates: the migration fails, naming the table, the key and the SELECT listing them', () => {
    expect(sql).toContain('EXCEPTION WHEN unique_violation THEN');
    expect(sql).toContain(
      "RAISE EXCEPTION 'Table % has rows sharing the unique key (%) of its entity: unique index % cannot be created. List them with: %"
    );
    expect(sql).toContain("'unique_codes', 'groupId, rank', 'unique_codes_group_id_rank_unique', 'SELECT group_id, rank, count(*)");
    expect(sql).not.toContain('index not created');
  });

  it('drops the framework indexes the entity no longer declares, never a table or row', () => {
    expect(sql).toContain(
      "AND c.relname <> ALL (ARRAY['unique_codes_code_unique', 'unique_codes_group_id_rank_unique', 'unique_codes_slug_unique']::text[])"
    );
    expect(uniqueIndexesSql('brands', [])).toContain('<> ALL (ARRAY[]::text[])');
    expect(sql).not.toMatch(/DROP TABLE|DELETE FROM|TRUNCATE/);
  });
});

describe('in the generated migration', () => {
  it('after the table and its CHECKs', () => {
    const generator = new SqlGenerator(testReport()) as unknown as {
      buildUniqueKeysSql(e: unknown, c: EnforcementRules): string;
    };
    expect(generator.buildUniqueKeysSql(uniqueCodeEntity, core)).toBe(
      uniqueIndexesSql('unique_codes', indexes(uniqueCodeEntity))
    );
  });
});
