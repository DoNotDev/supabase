// packages/providers/supabase/src/enforcement/sqlChecks.ts

/**
 * @fileoverview CHECK constraints from the entity descriptor (Supabase)
 * @description Derives the CHECK constraints of design doc §5 from
 * `describeEntity(entity)` and emits them as idempotent, additive SQL:
 *
 * | Rule | CHECK | Drafts / deleted |
 * |---|---|---|
 * | `required` | `status IN (HIDDEN_STATUSES) OR (col IS NOT NULL [AND col <> ''])` (`''` for text kinds) | relaxed |
 * | `length` | `col IS NULL OR char_length(col) …` | applied |
 * | `pattern` | `col IS NULL OR col ~ '…'` (JS regex → PG ARE, throws on unsupported syntax) | applied |
 * | `options` | `col IS NULL OR col IN (…)`; multiselect `col <@ '[…]'::jsonb` | applied |
 * | `status` options | `status IN (…)` (framework statuses and the entity's), when the entity declares its status rule (`fields.status.editable`) | applied |
 * | `range` | `col IS NULL OR (col >= min AND col <= max)` | applied |
 * | `integer` | `col IS NULL OR col = trunc(col)` | applied |
 * | `json` | `col IS NULL OR jsonb_typeof(col) IN (…)` | applied |
 *
 * Length, pattern, options and range come from the built-in value schema (the
 * same pipe actions the client runs); a field with `validation.schema` gets only
 * `required`, `integer` (kind) and `json` (no SQL twin of schema internals).
 * Email, url, `conditions.required` and multi-field invariants have no CHECK.
 *
 * Every constraint is named `<table>_<column>_<rule>` (`checkConstraintName`),
 * added `NOT VALID` (existing rows are not checked, never deleted or rewritten),
 * idempotent (the wanted definition is compared with `pg_get_constraintdef` of
 * the existing one), and a validated constraint is never dropped. A column whose
 * type cannot hold the rule (e.g. a legacy `text` column for a json kind) is
 * skipped with a NOTICE. `VALIDATE CONSTRAINT` is a separate, later migration.
 *
 * @version 0.1.0
 * @since 0.2.5
 * @author AMBROISE PARK Consulting
 */

import type { EnforcedEntityDescriptor, ValueKind } from '@donotdev/core/server';

import { checkConstraintName } from '../common/checkConstraints';
import type { CheckRule } from '../common/checkConstraints';

import { isObjectLike } from './errors';
import { sqlRegexLiteral, toPostgresRegex } from './pgRegex';

/** Column types (`format_type`) of each family a rule needs. */
const TEXT_TYPES = ['text', 'character varying'] as const;
const NUMERIC_TYPES = [
  'numeric',
  'integer',
  'bigint',
  'smallint',
  'double precision',
  'real',
] as const;
const JSONB_TYPES = ['jsonb'] as const;

/** Value kinds whose stored value is text (`''` counts as empty for `required`). */
const TEXT_KINDS: ReadonlySet<ValueKind> = new Set(['text']);

/** Base columns emitted by the table generator, not entity-checked here. */
const TECHNICAL_KEYS = new Set([
  'id',
  'createdAt',
  'updatedAt',
  'createdById',
  'updatedById',
  'status',
]);

/** One expression of a CHECK, valid for columns of `types` (`null` = any type). */
export interface CheckVariant {
  types: readonly string[] | null;
  expr: string;
}

/** A generated CHECK constraint. */
export interface CheckSpec {
  /** `<table>_<column>_<rule>` */
  name: string;
  table: string;
  column: string;
  rule: CheckRule;
  /** First variant whose `types` match the column type is used */
  variants: readonly CheckVariant[];
}

/** Entity shape read here (subset of `defineEntity()` output). */
export interface CheckEntity {
  collection: string;
  fields?: unknown;
}

function camelToSnake(str: string): string {
  return str.replace(/[A-Z]/g, (c) => `_${c.toLowerCase()}`);
}

/**
 * SQL text literal of `value` (single quotes doubled).
 *
 * @param value - Text to quote
 * @returns `'value'`
 */
export function sqlText(value: string): string {
  return `'${value.replace(/'/g, "''")}'`;
}

/** SQL literal of an option value (string or number); other values throw. */
function sqlOption(value: unknown, where: string): string {
  if (typeof value === 'string') return sqlText(value);
  if (typeof value === 'number' && Number.isFinite(value)) return String(value);
  throw new Error(`${where}: option value ${JSON.stringify(value)} has no SQL literal`);
}

/** Wrapper schema types (presence) around the value schema */
const WRAPPERS = new Set([
  'optional',
  'exact_optional',
  'nullable',
  'nullish',
  'undefinedable',
  'non_nullable',
  'non_nullish',
  'non_optional',
]);

function unwrap(schema: unknown): Record<string, unknown> | undefined {
  let current = schema;
  for (let depth = 0; depth < 8; depth++) {
    if (!isObjectLike(current) || typeof current.type !== 'string') return undefined;
    if (!WRAPPERS.has(current.type)) return current;
    current = current.wrapped;
  }
  return undefined;
}

/** Requirements of the pipe actions of `type` (e.g. every `regex`). */
function pipeRequirements(schema: Record<string, unknown>, type: string): unknown[] {
  const pipe = schema.pipe;
  if (!Array.isArray(pipe)) return [];
  return pipe
    .filter((action: unknown) => isObjectLike(action) && action.type === type)
    .map((action: Record<string, unknown>) => action.requirement);
}

function firstNumber(values: unknown[]): number | undefined {
  const n = values.find((value) => typeof value === 'number' && Number.isFinite(value));
  return typeof n === 'number' ? n : undefined;
}

/** JSON types (`jsonb_typeof`) a schema accepts, or `null` when it cannot tell. */
function jsonTypes(schema: unknown, depth = 0): Set<string> | null {
  const s = unwrap(schema);
  if (!s || depth > 8) return null;
  switch (s.type) {
    case 'array':
    case 'tuple':
    case 'loose_tuple':
    case 'strict_tuple':
    case 'tuple_with_rest':
      return new Set(['array']);
    case 'object':
    case 'loose_object':
    case 'strict_object':
    case 'object_with_rest':
    case 'record':
      return new Set(['object']);
    case 'string':
      return new Set(['string']);
    case 'number':
      return new Set(['number']);
    case 'boolean':
      return new Set(['boolean']);
    case 'literal': {
      const t = typeof s.literal;
      return t === 'string' || t === 'number' || t === 'boolean' ? new Set([t]) : null;
    }
    case 'picklist': {
      const options = Array.isArray(s.options) ? s.options : [];
      const types = new Set(options.map((o: unknown) => typeof o));
      return [...types].every((t) => t === 'string' || t === 'number') ? types : null;
    }
    case 'union':
    case 'variant': {
      const options = Array.isArray(s.options) ? s.options : [];
      const all = new Set<string>();
      for (const option of options) {
        const types = jsonTypes(option, depth + 1);
        if (!types) return null;
        for (const t of types) all.add(t);
      }
      return all.size > 0 ? all : null;
    }
    default:
      return null;
  }
}

/**
 * CHECK constraints of an entity, from its descriptor (design doc §5).
 *
 * @param entity - Entity from `defineEntity()` (its `fields` give columns and validation)
 * @param descriptor - `describeEntity(entity)`
 * @param hiddenStatuses - `HIDDEN_STATUSES` (statuses that relax `required`)
 * @returns One spec per constraint, in field order
 * @throws When a pattern has no exact PostgreSQL equivalent, an option value has
 * no SQL literal, or a constraint name exceeds 63 bytes
 *
 * @version 0.1.0
 * @since 0.2.5
 * @author AMBROISE PARK Consulting
 */
export function buildEntityChecks(
  entity: CheckEntity,
  descriptor: EnforcedEntityDescriptor,
  hiddenStatuses: readonly string[]
): CheckSpec[] {
  const table = entity.collection;
  const fields = isObjectLike(entity.fields) ? entity.fields : {};
  const checks: CheckSpec[] = [];
  const hidden = hiddenStatuses.map(sqlText).join(', ');

  for (const [key, field] of Object.entries(fields)) {
    if (TECHNICAL_KEYS.has(key) || !isObjectLike(field)) continue;
    const d = descriptor.fields[key];
    if (!d) continue;
    const column = camelToSnake(key);
    const where = `${descriptor.name}.${key}`;
    const add = (rule: CheckRule, variants: CheckVariant[]): void => {
      checks.push({ name: checkConstraintName(table, column, rule), table, column, rule, variants });
    };
    const kind = d.value.kind;
    const validation = isObjectLike(field.validation) ? field.validation : undefined;
    const ownSchema = validation?.schema !== undefined;
    const value = unwrap(d.value.schema);

    // required: relaxed for hidden statuses (drafts, soft-deleted)
    if (d.required === 'always') {
      const variants: CheckVariant[] = [];
      if (TEXT_KINDS.has(kind)) {
        variants.push({
          types: TEXT_TYPES,
          expr: `status IN (${hidden}) OR (${column} IS NOT NULL AND ${column} <> '')`,
        });
      }
      variants.push({ types: null, expr: `status IN (${hidden}) OR ${column} IS NOT NULL` });
      add('required', variants);
    }

    // Built-in value rules (no validation.schema: its internals have no SQL twin)
    if (!ownSchema && value) {
      if (kind === 'text' && value.type === 'string') {
        const min = firstNumber(pipeRequirements(value, 'min_length'));
        const max = firstNumber(pipeRequirements(value, 'max_length'));
        if (min !== undefined || max !== undefined) {
          const bounds = [
            ...(min !== undefined ? [`char_length(${column}) >= ${min}`] : []),
            ...(max !== undefined ? [`char_length(${column}) <= ${max}`] : []),
          ].join(' AND ');
          add('length', [{ types: TEXT_TYPES, expr: `${column} IS NULL OR (${bounds})` }]);
        }
        const patterns = pipeRequirements(value, 'regex').filter(
          (r): r is RegExp => r instanceof RegExp
        );
        if (patterns.length > 0) {
          const tests = patterns
            .map((regex) => {
              try {
                return `${column} ~ ${sqlRegexLiteral(toPostgresRegex(regex))}`;
              } catch (error) {
                throw new Error(`${where}: ${error instanceof Error ? error.message : String(error)}`);
              }
            })
            .join(' AND ');
          add('pattern', [{ types: TEXT_TYPES, expr: `${column} IS NULL OR (${tests})` }]);
        }
      }

      // Static options: picklist (select, radio, combobox, string switch) / array of picklist (multiselect)
      if (value.type === 'picklist' && Array.isArray(value.options)) {
        const options: unknown[] = value.options;
        const numeric = options.every((o) => typeof o === 'number');
        add('options', [
          {
            types: numeric ? NUMERIC_TYPES : TEXT_TYPES,
            expr: `${column} IS NULL OR ${column} IN (${options.map((o) => sqlOption(o, where)).join(', ')})`,
          },
        ]);
      } else if (value.type === 'array') {
        const item = unwrap(value.item);
        if (item?.type === 'picklist' && Array.isArray(item.options)) {
          const list = JSON.stringify(item.options);
          add('options', [
            { types: JSONB_TYPES, expr: `${column} IS NULL OR ${column} <@ ${sqlText(list)}::jsonb` },
          ]);
        }
      }

      if ((kind === 'number' || kind === 'integer') && value.type === 'number') {
        const min = firstNumber(pipeRequirements(value, 'min_value'));
        const max = firstNumber(pipeRequirements(value, 'max_value'));
        if (min !== undefined || max !== undefined) {
          const bounds = [
            ...(min !== undefined ? [`${column} >= ${min}`] : []),
            ...(max !== undefined ? [`${column} <= ${max}`] : []),
          ].join(' AND ');
          add('range', [{ types: NUMERIC_TYPES, expr: `${column} IS NULL OR (${bounds})` }]);
        }
      }
    }

    if (kind === 'integer') {
      add('integer', [{ types: NUMERIC_TYPES, expr: `${column} IS NULL OR ${column} = trunc(${column})` }]);
    }

    if (kind === 'json') {
      const types = jsonTypes(d.value.schema);
      if (types) {
        add('json', [
          {
            types: JSONB_TYPES,
            expr: `${column} IS NULL OR jsonb_typeof(${column}) IN (${[...types].sort().map(sqlText).join(', ')})`,
          },
        ]);
      }
    }
  }

  // status: allowed values, when the entity declares its status rule (status in the write
  // check): the framework statuses and the entity's own
  if (descriptor.access.checked.includes('status')) {
    const value = unwrap(descriptor.fields['status']?.value.schema);
    if (value?.type === 'picklist' && Array.isArray(value.options)) {
      const where = `${descriptor.name}.status`;
      checks.push({
        name: checkConstraintName(table, 'status', 'options'),
        table,
        column: 'status',
        rule: 'options',
        variants: [{ types: TEXT_TYPES, expr: `status IN (${(value.options as unknown[]).map((o) => sqlOption(o, where)).join(', ')})` }],
      });
    }
  }
  return checks;
}

/** Dollar-quote tag of CHECK expressions inside the DO block. */
const EXPR_TAG = '$dndev_expr$';
/** Temporary constraint used to read the normalized definition. */
const PROBE = 'dndev_check_probe';

/**
 * Idempotent SQL of one CHECK constraint (a `DO` block).
 *
 * Picks the expression for the column type; reads the normalized definition by
 * adding a `NOT VALID` probe and reading `pg_get_constraintdef`; then adds the
 * constraint when missing, leaves it when equal, replaces it when it differs and
 * is not validated, and keeps a validated one (WARNING). Rows are never touched.
 *
 * @param spec - Constraint from {@link buildEntityChecks}
 * @returns The `DO $dndev$ … $dndev$;` block
 * @throws When an expression contains the dollar-quote tag
 *
 * @version 0.1.0
 * @since 0.2.5
 * @author AMBROISE PARK Consulting
 */
export function checkConstraintSql(spec: CheckSpec): string {
  const rel = sqlText(`"${spec.table}"`);
  const branches = spec.variants.map((variant, index) => {
    if (variant.expr.includes(EXPR_TAG) || variant.expr.includes('$dndev$')) {
      throw new Error(`${spec.name}: expression contains a reserved dollar-quote tag`);
    }
    const assign = `expr := ${EXPR_TAG}${variant.expr}${EXPR_TAG};`;
    const keyword = index === 0 ? 'IF' : 'ELSIF';
    if (variant.types === null) {
      return index === 0 ? `  ${assign}` : `  ELSE\n    ${assign}`;
    }
    return `  ${keyword} col_type = ANY (ARRAY[${variant.types.map(sqlText).join(', ')}]) THEN\n    ${assign}`;
  });
  const hasTyped = spec.variants.some((variant) => variant.types !== null);
  const select = hasTyped ? `${branches.join('\n')}\n  END IF;` : branches.join('\n');
  const name = sqlText(spec.name);
  const table = sqlText(spec.table);

  return `-- ${spec.name} (${spec.rule})
DO $dndev$
DECLARE
  col_type text;
  expr text;
  wanted text;
  existing text;
  is_validated boolean;
BEGIN
  SELECT format_type(a.atttypid, a.atttypmod) INTO col_type
    FROM pg_attribute a
    WHERE a.attrelid = ${rel}::regclass AND a.attname = ${sqlText(spec.column)} AND NOT a.attisdropped;
  IF col_type IS NULL THEN
    RAISE NOTICE 'dndev: % skipped: column missing', ${name};
    RETURN;
  END IF;
${select}
  IF expr IS NULL THEN
    RAISE NOTICE 'dndev: % skipped: column type % cannot hold the rule', ${name}, col_type;
    RETURN;
  END IF;
  EXECUTE format('ALTER TABLE %I ADD CONSTRAINT %I CHECK (%s) NOT VALID', ${table}, '${PROBE}', expr);
  SELECT pg_get_constraintdef(c.oid) INTO wanted
    FROM pg_constraint c WHERE c.conrelid = ${rel}::regclass AND c.conname = '${PROBE}';
  EXECUTE format('ALTER TABLE %I DROP CONSTRAINT %I', ${table}, '${PROBE}');
  SELECT pg_get_constraintdef(c.oid), c.convalidated INTO existing, is_validated
    FROM pg_constraint c WHERE c.conrelid = ${rel}::regclass AND c.conname = ${name};
  IF existing IS NULL THEN
    EXECUTE format('ALTER TABLE %I ADD CONSTRAINT %I CHECK (%s) NOT VALID', ${table}, ${name}, expr);
  ELSIF regexp_replace(existing, ' NOT VALID$', '') = regexp_replace(wanted, ' NOT VALID$', '') THEN
    NULL;
  ELSIF is_validated THEN
    RAISE WARNING 'dndev: % is validated and differs from the entity: kept (never dropped); replace it by hand', ${name};
  ELSE
    EXECUTE format('ALTER TABLE %I DROP CONSTRAINT %I', ${table}, ${name});
    EXECUTE format('ALTER TABLE %I ADD CONSTRAINT %I CHECK (%s) NOT VALID', ${table}, ${name}, expr);
  END IF;
END
$dndev$;`;
}
