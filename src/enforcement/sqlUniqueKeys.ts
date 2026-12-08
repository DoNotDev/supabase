// packages/providers/supabase/src/enforcement/sqlUniqueKeys.ts

/**
 * @fileoverview Unique indexes of an entity's `uniqueKeys`
 * @description Each `uniqueKeys` entry becomes a unique index, with the semantics the CRUD
 * functions check (packages/functions/src/supabase/crud/create.ts / update.ts
 * `checkUniqueKeys`): text values compared case-insensitively (`lower(col)`); a key with an
 * empty or null value is not checked (NULLs are distinct in a unique index; `col <> ''` for
 * text columns); a soft-deleted row (`REMOVED_STATUS`) is gone and never counts; app
 * statuses count; `skipForDrafts` leaves drafts out too (the index never refuses a row the
 * functions accept). `findOrCreate` needs nothing (the function returns the existing row; a
 * direct insert of a duplicate is refused).
 *
 * Re-runnable and convergent: the index carries its definition as a comment
 * (`dndev:unique:<definition>`); a framework index of that name with another definition is
 * dropped and rebuilt, a hand-made index of that name is left as is (WARNING); framework
 * indexes the entity no longer declares are dropped (indexes only, never data). Existing
 * duplicates fail the migration (fail loud): the error names the table and the key and
 * gives the SELECT that lists the duplicates.
 *
 * @version 0.1.0
 * @since 0.3.1
 * @author AMBROISE PARK Consulting
 */

import type { EnforcedEntityDescriptor } from '@donotdev/core/server';

import { ENFORCEMENT_ERROR_CODES, EnforcementError, isRecord } from './errors';
import { sqlText } from './sqlChecks';
import { FRAMEWORK_MARKER } from './sqlMarker';

/** Comment prefix that marks an index as generated from `uniqueKeys`. */
export const UNIQUE_INDEX_COMMENT_PREFIX = `${FRAMEWORK_MARKER}unique:`;

/** Postgres identifier length limit (longer names are truncated). */
const MAX_IDENTIFIER = 63;

/** One `uniqueKeys` entry as the generator reads it (`UniqueKeyDefinition`). */
interface UniqueKeyInput {
  fields: string[];
  skipForDrafts?: boolean;
}

/** One generated unique index. */
export interface UniqueIndex {
  /** Index name (≤ 63 characters, deterministic) */
  name: string;
  /** `(<expressions>)[ WHERE <predicate>]` */
  definition: string;
  /** Entity fields of the key (messages) */
  fields: string[];
  /** SELECT listing the rows that share a key (duplicates block the index) */
  duplicatesQuery: string;
}

function camelToSnake(str: string): string {
  return str.replace(/[A-Z]/g, (c) => `_${c.toLowerCase()}`);
}

/** 8-hex FNV-1a hash of `text` (stable index name suffix). */
function shortHash(text: string): string {
  let hash = 0x811c9dc5;
  for (let i = 0; i < text.length; i++) {
    hash ^= text.charCodeAt(i);
    hash = Math.imul(hash, 0x01000193) >>> 0;
  }
  return hash.toString(16).padStart(8, '0');
}

/** `<table>_<col>…_unique`, shortened with a hash past 63 characters. */
function indexName(table: string, columns: readonly string[]): string {
  const name = `${table}_${columns.join('_')}_unique`;
  if (name.length <= MAX_IDENTIFIER) return name;
  return `${name.slice(0, MAX_IDENTIFIER - 9)}_${shortHash(name)}`;
}

/** The entity's `uniqueKeys`, checked (defineEntity validated the field names). */
function uniqueKeysOf(entity: Record<string, unknown>): UniqueKeyInput[] {
  const keys = entity.uniqueKeys;
  if (keys === undefined) return [];
  if (!Array.isArray(keys)) {
    throw new EnforcementError(
      `${String(entity.name)}: uniqueKeys must be an array`,
      ENFORCEMENT_ERROR_CODES.GENERATION_ERROR
    );
  }
  return keys.map((key: unknown, index) => {
    if (!isRecord(key) || !Array.isArray(key.fields) || key.fields.length === 0 || !key.fields.every((f) => typeof f === 'string')) {
      throw new EnforcementError(
        `${String(entity.name)}: uniqueKeys[${index}].fields must be a non-empty list of field names`,
        ENFORCEMENT_ERROR_CODES.GENERATION_ERROR
      );
    }
    return { fields: key.fields as string[], skipForDrafts: key.skipForDrafts === true };
  });
}

/**
 * Unique indexes of an entity's `uniqueKeys` (see the file header for the semantics).
 *
 * @param entity - The entity (`defineEntity` result)
 * @param descriptor - Its descriptor (value kinds: text columns are compared lower-cased)
 * @param removedStatus - `REMOVED_STATUS` of the app's core (`deleted`): such rows never count
 * @returns One index per entry, in order
 * @throws EnforcementError when an entry names a field the entity does not have
 *
 * @version 0.1.0
 * @since 0.3.1
 * @author AMBROISE PARK Consulting
 */
export function uniqueIndexesOf(
  entity: Record<string, unknown> & { collection: string },
  descriptor: EnforcedEntityDescriptor,
  removedStatus: string
): UniqueIndex[] {
  return uniqueKeysOf(entity).map((key) => {
    const columns: string[] = [];
    const expressions: string[] = [];
    const predicates: string[] = [];
    for (const field of key.fields) {
      const described = descriptor.fields[field];
      if (!described) {
        throw new EnforcementError(
          `${String(entity.name)}: uniqueKeys field '${field}' is not a field of the entity`,
          ENFORCEMENT_ERROR_CODES.GENERATION_ERROR
        );
      }
      const column = camelToSnake(field);
      columns.push(column);
      if (described.value.kind === 'text') {
        expressions.push(`lower(${column})`);
        predicates.push(`${column} <> ''`);
      } else {
        expressions.push(column);
      }
    }
    // A soft-deleted row is gone; with skipForDrafts, drafts never conflict either
    const excluded = key.skipForDrafts ? [removedStatus, 'draft'] : [removedStatus];
    predicates.push(
      excluded.length === 1
        ? `status <> ${sqlText(excluded[0]!)}`
        : `status NOT IN (${excluded.map(sqlText).join(', ')})`
    );
    const where = predicates.join(' AND ');
    const keyList = expressions.join(', ');
    return {
      name: indexName(entity.collection, columns),
      definition: `(${keyList}) WHERE ${where}`,
      fields: key.fields,
      duplicatesQuery: `SELECT ${keyList}, count(*) AS row_count, array_agg(id) AS ids FROM public."${entity.collection}" WHERE ${where} GROUP BY ${keyList} HAVING count(*) > 1;`,
    };
  });
}

/**
 * SQL of an entity's unique indexes: per index one DO block (drop a same-named framework
 * index whose definition changed, create it if missing, comment it; existing duplicates
 * fail the migration with the table, the key and the SELECT listing them), then one DO block
 * dropping the framework unique indexes of the table the entity no longer declares.
 *
 * @param table - Table name (validated `[a-zA-Z0-9_]+` by the caller)
 * @param indexes - {@link uniqueIndexesOf}
 * @returns The statements
 *
 * @version 0.1.0
 * @since 0.3.1
 * @author AMBROISE PARK Consulting
 */
export function uniqueIndexesSql(table: string, indexes: readonly UniqueIndex[]): string {
  const blocks = indexes.map(({ name, definition, fields, duplicatesQuery }) => {
    const comment = sqlText(`${UNIQUE_INDEX_COMMENT_PREFIX}${definition}`);
    return `-- Unique key ${name}: ${definition}
DO $dndev_unique$
DECLARE
  existing text;
BEGIN
  SELECT coalesce(obj_description(c.oid, 'pg_class'), '') INTO existing
  FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
  WHERE n.nspname = 'public' AND c.relname = ${sqlText(name)};
  IF FOUND THEN
    IF existing = ${comment} THEN
      RETURN;
    ELSIF existing NOT LIKE ${sqlText(`${UNIQUE_INDEX_COMMENT_PREFIX}%`)} THEN
      RAISE WARNING '%: an index of that name exists and was not generated from uniqueKeys; left as is.', ${sqlText(name)};
      RETURN;
    END IF;
    EXECUTE 'DROP INDEX public.${name}';
  END IF;
  BEGIN
    CREATE UNIQUE INDEX IF NOT EXISTS ${name} ON public."${table}" ${definition};
  EXCEPTION WHEN unique_violation THEN
    RAISE EXCEPTION 'Table % has rows sharing the unique key (%) of its entity: unique index % cannot be created. List them with: %   Then remove or change the duplicates and re-run this migration.',
      ${sqlText(table)}, ${sqlText(fields.join(', '))}, ${sqlText(name)}, ${sqlText(duplicatesQuery)}
      USING ERRCODE = 'unique_violation';
  END;
  COMMENT ON INDEX public.${name} IS ${comment};
END $dndev_unique$;`;
  });
  const kept = indexes.map(({ name }) => sqlText(name)).join(', ');
  blocks.push(`-- Unique keys no longer declared by ${table}: their framework indexes are dropped (no data change)
DO $dndev_unique$
DECLARE
  stale record;
BEGIN
  FOR stale IN
    SELECT c.relname FROM pg_index i
    JOIN pg_class c ON c.oid = i.indexrelid
    JOIN pg_class t ON t.oid = i.indrelid
    JOIN pg_namespace n ON n.oid = t.relnamespace
    WHERE n.nspname = 'public' AND t.relname = ${sqlText(table)}
      AND obj_description(c.oid, 'pg_class') LIKE ${sqlText(`${UNIQUE_INDEX_COMMENT_PREFIX}%`)}
      AND c.relname <> ALL (ARRAY[${kept}]::text[])
  LOOP
    EXECUTE format('DROP INDEX public.%I', stale.relname);
  END LOOP;
END $dndev_unique$;`);
  return blocks.join('\n\n');
}
