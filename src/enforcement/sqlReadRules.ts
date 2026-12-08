// packages/providers/supabase/src/enforcement/sqlReadRules.ts

/**
 * @fileoverview Read conditions and mirror fields in SQL
 * @description The Postgres translation of an entity's read conditions (`access.readWhen`)
 * and mirror fields (`mirror: { of, field }`), from the entity descriptor:
 * - Conditions: one SQL expression each, AND-ed by the generator into the one generated
 *   `<table>_select` policy (`{ now: 'instant' }` → `now()`, `{ now: 'date', timeZone }` →
 *   `(now() AT TIME ZONE '<zone>')::date`; an empty column fails the comparison: the row
 *   is hidden). One framework index per condition column and per mirror's reference column
 *   (`dndev:index:` marker), as Supabase advises for the columns policies filter on.
 * - Mirrors: two framework trigger functions, `SECURITY DEFINER`, `search_path = ''` (the row
 *   writer may not read the parent nor update the children): `public.dndev_mirror_pull`
 *   (trigger `<child>_mirror_<column>`, `BEFORE INSERT OR UPDATE` on the child: the column
 *   takes the parent's value; it sorts after `<child>_editable_guard`, so a value sent below
 *   admin is refused first, any other is overwritten) and `public.dndev_mirror_push` (trigger
 *   `<parent>_mirror_<child>_<column>`, `AFTER UPDATE OF <field> OR DELETE` on the parent: the
 *   children whose value differs take the new one; a deleted parent empties them). Every
 *   apply runs the reconcile statements (children out of step take their parent's value, or
 *   none): they backfill on the first deploy and touch no row afterwards. Framework mirror
 *   triggers the entities no longer declare are dropped.
 * The cross-entity rules a single entity cannot check are checked here, once every entity is
 * known: the source entity and field exist, same value kind, the source is not a mirror, the
 * mirror is not more visible than its source (no leak), unless the entity's read conditions
 * pin it to one value (`==` a literal) and no owner reads outside them.
 * The enforcement entry imports no runtime code from `@donotdev/core`: the operators, the
 * always-read base fields and the role levels are mirrored here.
 *
 * @version 0.1.0
 * @since 0.3.9
 * @author AMBROISE PARK Consulting
 */

import type {
  EnforcedEntityDescriptor,
  EntityAccessDescriptor,
  RowCondition,
} from '@donotdev/core/server';

import { ENFORCEMENT_ERROR_CODES, EnforcementError } from './errors';
import { sqlText } from './sqlChecks';
import { FRAMEWORK_MARKER } from './sqlMarker';

/** Comment prefix of a framework index of a read rule column (`dndev:index:<definition>`). */
export const RULE_INDEX_COMMENT_PREFIX = `${FRAMEWORK_MARKER}index:`;

/** Postgres identifier length limit (longer names are truncated). */
const MAX_IDENTIFIER = 63;

/** SQL operator of each read condition operator (`ROW_CONDITION_OPERATORS` of @donotdev/core). */
const SQL_OPERATOR: Readonly<Record<RowCondition['operator'], string>> = {
  '==': '=',
  '<': '<',
  '<=': '<=',
  '>': '>',
  '>=': '>=',
};

/** Base fields every reader of a row reads (the adapters select them), whatever their visibility. */
const ALWAYS_READ_FIELDS: ReadonlySet<string> = new Set(['id', 'status']);

/** Role levels of `hasRoleAccess`; `technical` and `owner` sources are for admins, `hidden` for nobody. */
const SOURCE_LEVEL: Readonly<Record<string, number>> = {
  guest: 0,
  user: 1,
  admin: 2,
  technical: 2,
  owner: 2,
  super: 3,
  hidden: 4,
};

/** Who sees a mirror column of each visibility: an `owner` mirror shows to any owner (a user). */
const MIRROR_LEVEL: Readonly<Record<string, number>> = { ...SOURCE_LEVEL, owner: 1 };

function camelToSnake(str: string): string {
  return str.replace(/[A-Z]/g, (c) => `_${c.toLowerCase()}`);
}

/** 8-hex FNV-1a hash of `text` (stable name suffix). */
function shortHash(text: string): string {
  let hash = 0x811c9dc5;
  for (let i = 0; i < text.length; i++) {
    hash ^= text.charCodeAt(i);
    hash = Math.imul(hash, 0x01000193) >>> 0;
  }
  return hash.toString(16).padStart(8, '0');
}

/** `name`, shortened with a hash past 63 characters. */
function identifier(name: string): string {
  return name.length <= MAX_IDENTIFIER ? name : `${name.slice(0, MAX_IDENTIFIER - 9)}_${shortHash(name)}`;
}

/** SQL of a read condition's value. */
function operandSql(value: RowCondition['value'], where: string): string {
  if (typeof value === 'string') return sqlText(value);
  if (typeof value === 'number' && Number.isFinite(value)) return String(value);
  if (typeof value === 'boolean') return value ? 'TRUE' : 'FALSE';
  if (typeof value === 'object' && value !== null && value.now === 'instant') return 'now()';
  if (typeof value === 'object' && value !== null && value.now === 'date' && typeof value.timeZone === 'string') {
    return `(now() AT TIME ZONE ${sqlText(value.timeZone)})::date`;
  }
  throw new EnforcementError(`${where}: read condition value ${JSON.stringify(value)} has no SQL form`, ENFORCEMENT_ERROR_CODES.GENERATION_ERROR);
}

/**
 * The read conditions of an entity as one SQL expression (AND), or null without conditions.
 *
 * @param readWhen - `access.readWhen` of the descriptor
 * @param where - Entity name (errors)
 * @returns e.g. `brand_status = 'available' AND ends_on >= (now() AT TIME ZONE 'Europe/Paris')::date`
 * @throws EnforcementError on an operator or value the SQL cannot say
 */
export function readConditionsSql(readWhen: EntityAccessDescriptor['readWhen'], where: string): string | null {
  if (readWhen.length === 0) return null;
  return readWhen
    .map((condition) => {
      const operator = SQL_OPERATOR[condition.operator];
      if (!operator) {
        throw new EnforcementError(
          `${where}: read condition operator ${JSON.stringify(condition.operator)} (use ${Object.keys(SQL_OPERATOR).join(', ')})`,
          ENFORCEMENT_ERROR_CODES.GENERATION_ERROR
        );
      }
      return `${camelToSnake(condition.field)} ${operator} ${operandSql(condition.value, where)}`;
    })
    .join(' AND ');
}

/** One mirror field, as the SQL needs it (columns and tables). */
export interface MirrorSpec {
  /** `Entity.field` (messages) */
  where: string;
  /** Child table (the entity declaring the mirror) */
  childTable: string;
  /** Mirror column of the child */
  column: string;
  /** Reference column of the child (`mirror.of`) */
  viaColumn: string;
  /** Parent table (`validation.reference` of `of`) */
  parentTable: string;
  /** Copied column of the parent (`mirror.field`) */
  parentColumn: string;
  /** Pull trigger on the child */
  pullTrigger: string;
  /** Push trigger on the parent */
  pushTrigger: string;
}

/** Entity shape the mirror resolver reads (name, collection). */
interface MirrorEntity {
  name: unknown;
  collection: string;
}

/** True when the entity's read conditions pin `field` to one literal (`==`). */
function pinned(access: EntityAccessDescriptor, field: string): boolean {
  return access.readWhen.some(
    (condition) => condition.field === field && condition.operator === '==' && typeof condition.value !== 'object'
  );
}

/** Level of the readers of a source field: its visibility, never below the parent's read role. */
function sourceLevel(parent: EnforcedEntityDescriptor, field: string): number {
  const readLevel = SOURCE_LEVEL[parent.access.roles.read] ?? SOURCE_LEVEL.admin!;
  if (ALWAYS_READ_FIELDS.has(field)) return readLevel;
  return Math.max(SOURCE_LEVEL[parent.fields[field]!.visibleAt] ?? SOURCE_LEVEL.admin!, readLevel);
}

/**
 * The mirror fields of the selected entities, checked against their source entities (all
 * entities of the app): the source collection has an entity with the field, the source is
 * not itself a mirror, both hold the same value kind, and the mirror is not more visible
 * than the source (a guest-visible copy of an admin-only field would publish it), unless the
 * child's read conditions pin the mirror to one literal and the child has no owners (readers
 * below admin then only ever see that literal).
 *
 * @param selected - The entities emitted
 * @param all - Every entity of the app (the sources)
 * @param describe - `describeEntity` of the app's core
 * @returns One spec per mirror field, in entity and field order
 * @throws EnforcementError naming the entity, the field and the fix
 */
export function mirrorsOf(
  selected: readonly MirrorEntity[],
  all: readonly MirrorEntity[],
  describe: (entity: unknown) => EnforcedEntityDescriptor
): MirrorSpec[] {
  const specs: MirrorSpec[] = [];
  for (const entity of selected) {
    const child = describe(entity);
    for (const [name, field] of Object.entries(child.fields)) {
      const mirror = field.mirror;
      if (!mirror) continue;
      const where = `${String(entity.name)}.${name}`;
      const fail = (message: string): never => {
        throw new EnforcementError(`${where}: mirror of ${mirror.collection}.${mirror.field}: ${message}`, ENFORCEMENT_ERROR_CODES.GENERATION_ERROR);
      };
      const parentEntity = all.find((candidate) => candidate.collection === mirror.collection);
      if (!parentEntity) fail(`no entity of the app has the collection '${mirror.collection}'.`);
      const parent = describe(parentEntity);
      const source = parent.fields[mirror.field];
      if (!source) fail(`'${mirror.field}' is not a field of ${String(parentEntity!.name)}.`);
      if (source!.mirror) fail(`the source is itself a mirror: a mirror reads one hop only; mirror ${source!.mirror!.collection}.${source!.mirror!.field} through a reference to it.`);
      if (source!.value.kind !== field.value.kind) {
        fail(`the mirror holds ${field.value.kind}, the source ${source!.value.kind}: give the mirror the source's type.`);
      }
      const mirrorLevel = MIRROR_LEVEL[field.visibleAt] ?? SOURCE_LEVEL.admin!;
      const readersOfSource = sourceLevel(parent, mirror.field);
      const pinnedForReaders = pinned(child.access, name) && child.access.owners.length === 0;
      if (mirrorLevel < readersOfSource && !pinnedForReaders) {
        fail(
          `visibility '${field.visibleAt}' shows it to more callers than read the source (${String(parentEntity!.name)} access.read '${parent.access.roles.read}', ${mirror.field} visibility '${source!.visibleAt}'): it would publish the source. Restrict the mirror's visibility, or pin it with a read condition ({ field: '${name}', operator: '==', value: <literal> }) on an entity without owners.`
        );
      }
      const column = camelToSnake(name);
      const parentColumn = camelToSnake(mirror.field);
      const pullTrigger = `${entity.collection}_mirror_${column}`;
      const pushTrigger = `${mirror.collection}_mirror_${entity.collection}_${column}`;
      for (const trigger of [pullTrigger, pushTrigger]) {
        if (trigger.length > MAX_IDENTIFIER) {
          fail(`trigger name ${trigger} is longer than ${MAX_IDENTIFIER} characters (Postgres would cut it): shorten the collection or the field name.`);
        }
      }
      specs.push({
        where,
        childTable: entity.collection,
        column,
        viaColumn: camelToSnake(mirror.via),
        parentTable: mirror.collection,
        parentColumn,
        pullTrigger,
        pushTrigger,
      });
    }
  }
  return specs;
}

/**
 * The two framework trigger functions of the mirrors (see the file header). Both
 * `SECURITY DEFINER` with an empty `search_path`; their arguments are fixed per trigger.
 *
 * @returns `CREATE OR REPLACE FUNCTION` statements (re-runnable)
 */
export function mirrorFunctionsSql(): string {
  return `-- Framework mirror fields: the child column takes the parent's value (pull), parent changes reach the children (push)
CREATE OR REPLACE FUNCTION public.dndev_mirror_pull()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
DECLARE
  -- TG_ARGV: mirror column, reference column, parent table, parent column
  via text := pg_catalog.to_jsonb(NEW) ->> TG_ARGV[1];
  value jsonb;
BEGIN
  IF via IS NOT NULL THEN
    EXECUTE pg_catalog.format('SELECT pg_catalog.to_jsonb(p.%I) FROM %I.%I p WHERE p.id = $1::uuid', TG_ARGV[3], TG_TABLE_SCHEMA, TG_ARGV[2])
      INTO value USING via;
  END IF;
  NEW := pg_catalog.jsonb_populate_record(NEW, pg_catalog.jsonb_build_object(TG_ARGV[0], value));
  RETURN NEW;
END;
$$;

CREATE OR REPLACE FUNCTION public.dndev_mirror_push()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = ''
AS $$
BEGIN
  -- TG_ARGV: child table, mirror column, reference column, parent column
  IF TG_OP = 'DELETE' THEN
    EXECUTE pg_catalog.format('UPDATE %I.%I SET %I = NULL WHERE %I = $1 AND %I IS NOT NULL',
      TG_TABLE_SCHEMA, TG_ARGV[0], TG_ARGV[1], TG_ARGV[2], TG_ARGV[1]) USING OLD.id;
    RETURN OLD;
  END IF;
  EXECUTE pg_catalog.format('UPDATE %1$I.%2$I c SET %3$I = p.%5$I FROM %1$I.%6$I p WHERE p.id = $1 AND c.%4$I = p.id AND c.%3$I IS DISTINCT FROM p.%5$I',
    TG_TABLE_SCHEMA, TG_ARGV[0], TG_ARGV[1], TG_ARGV[2], TG_ARGV[3], TG_TABLE_NAME) USING NEW.id;
  RETURN NEW;
END;
$$;
`;
}

/**
 * The triggers of the mirrors (pull on the child, push on the parent), each dropped and
 * created again, then the reconcile statements (children out of step take their parent's
 * value; children without a parent are emptied).
 *
 * @param specs - {@link mirrorsOf}
 * @returns The statements, '' without mirrors
 */
export function mirrorTriggersSql(specs: readonly MirrorSpec[]): string {
  return specs
    .map((m) => {
      const child = `public."${m.childTable}"`;
      const parent = `public."${m.parentTable}"`;
      return `-- Mirror ${m.where}: ${m.childTable}.${m.column} = ${m.parentTable}.${m.parentColumn} of ${m.viaColumn}
DROP TRIGGER IF EXISTS ${m.pullTrigger} ON ${child};
CREATE TRIGGER ${m.pullTrigger}
  BEFORE INSERT OR UPDATE ON ${child}
  FOR EACH ROW
  EXECUTE PROCEDURE public.dndev_mirror_pull(${[m.column, m.viaColumn, m.parentTable, m.parentColumn].map(sqlText).join(', ')});
DROP TRIGGER IF EXISTS ${m.pushTrigger} ON ${parent};
CREATE TRIGGER ${m.pushTrigger}
  AFTER UPDATE OF ${m.parentColumn} OR DELETE ON ${parent}
  FOR EACH ROW
  EXECUTE PROCEDURE public.dndev_mirror_push(${[m.childTable, m.column, m.viaColumn, m.parentColumn].map(sqlText).join(', ')});
-- Reconcile (backfills the first time, then touches no row)
UPDATE ${child} c SET ${m.column} = p.${m.parentColumn} FROM ${parent} p WHERE p.id = c.${m.viaColumn} AND c.${m.column} IS DISTINCT FROM p.${m.parentColumn};
UPDATE ${child} c SET ${m.column} = NULL WHERE c.${m.column} IS NOT NULL AND NOT EXISTS (SELECT 1 FROM ${parent} p WHERE p.id = c.${m.viaColumn});`;
    })
    .join('\n\n');
}

/**
 * Drops the framework mirror triggers (those calling `dndev_mirror_pull` / `dndev_mirror_push`)
 * on the tables of `tables` that the entities no longer declare.
 *
 * @param tables - Tables whose mirror triggers this SQL owns (every entity's, both sides)
 * @param specs - The mirrors kept ({@link mirrorsOf})
 * @returns One DO block
 */
export function staleMirrorTriggersSql(tables: readonly string[], specs: readonly MirrorSpec[]): string {
  const kept = specs.flatMap((m) => [`${m.childTable}.${m.pullTrigger}`, `${m.parentTable}.${m.pushTrigger}`]);
  return `-- Mirror triggers no longer declared by an entity: dropped (no data change)
DO $dndev_mirror$
DECLARE
  stale record;
BEGIN
  FOR stale IN
    SELECT c.relname, t.tgname FROM pg_catalog.pg_trigger t
    JOIN pg_catalog.pg_class c ON c.oid = t.tgrelid
    JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
    JOIN pg_catalog.pg_proc f ON f.oid = t.tgfoid
    JOIN pg_catalog.pg_namespace fn ON fn.oid = f.pronamespace
    WHERE n.nspname = 'public' AND NOT t.tgisinternal
      AND fn.nspname = 'public' AND f.proname IN ('dndev_mirror_pull', 'dndev_mirror_push')
      AND c.relname = ANY (ARRAY[${tables.map(sqlText).join(', ')}]::text[])
      AND (c.relname || '.' || t.tgname) <> ALL (ARRAY[${kept.map(sqlText).join(', ')}]::text[])
  LOOP
    EXECUTE pg_catalog.format('DROP TRIGGER %I ON public.%I', stale.tgname, stale.relname);
  END LOOP;
END $dndev_mirror$;`;
}

/**
 * Framework indexes of a table's read rule columns (read condition columns, mirror reference
 * columns): one per column, `<table>_<column>_rule_idx`, created if missing and marked
 * (`dndev:index:(<column>)`); an index of that name not made by the framework is left as is
 * (WARNING); framework indexes of columns no longer listed are dropped (indexes only).
 *
 * @param table - Table name (validated `[a-zA-Z0-9_]+` by the caller)
 * @param columns - Columns to index, in order (duplicates ignored)
 * @returns The statements
 */
export function ruleIndexesSql(table: string, columns: readonly string[]): string {
  const unique = [...new Set(columns)];
  const names = unique.map((column) => identifier(`${table}_${column}_rule_idx`));
  const blocks = unique.map((column, i) => {
    const name = names[i]!;
    const comment = sqlText(`${RULE_INDEX_COMMENT_PREFIX}(${column})`);
    return `DO $dndev_index$
DECLARE
  existing text;
BEGIN
  SELECT coalesce(obj_description(c.oid, 'pg_class'), '') INTO existing
  FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
  WHERE n.nspname = 'public' AND c.relname = ${sqlText(name)};
  IF FOUND AND existing NOT LIKE ${sqlText(`${RULE_INDEX_COMMENT_PREFIX}%`)} THEN
    RAISE WARNING '%: an index of that name exists and was not made by the framework; left as is.', ${sqlText(name)};
    RETURN;
  END IF;
  CREATE INDEX IF NOT EXISTS ${name} ON public."${table}" (${column});
  COMMENT ON INDEX public.${name} IS ${comment};
END $dndev_index$;`;
  });
  blocks.push(`DO $dndev_index$
DECLARE
  stale record;
BEGIN
  FOR stale IN
    SELECT c.relname FROM pg_index i
    JOIN pg_class c ON c.oid = i.indexrelid
    JOIN pg_class t ON t.oid = i.indrelid
    JOIN pg_namespace n ON n.oid = t.relnamespace
    WHERE n.nspname = 'public' AND t.relname = ${sqlText(table)}
      AND obj_description(c.oid, 'pg_class') LIKE ${sqlText(`${RULE_INDEX_COMMENT_PREFIX}%`)}
      AND c.relname <> ALL (ARRAY[${names.map(sqlText).join(', ')}]::text[])
  LOOP
    EXECUTE format('DROP INDEX public.%I', stale.relname);
  END LOOP;
END $dndev_index$;`);
  return `-- Indexes of the read rule columns of ${table} (read conditions, mirror references)\n${blocks.join('\n')}`;
}

/**
 * Columns of a table the read rules filter on: the read condition columns of its entity and
 * the reference columns of its mirrors (the parent's push updates the children by them).
 *
 * @param descriptor - The entity's descriptor
 * @returns Columns, in order
 */
export function ruleColumnsOf(descriptor: EnforcedEntityDescriptor): string[] {
  return [
    ...descriptor.access.readWhen.map((condition) => camelToSnake(condition.field)),
    ...Object.values(descriptor.fields).flatMap((field) => (field.mirror ? [camelToSnake(field.mirror.via)] : [])),
  ];
}
