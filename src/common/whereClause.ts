// packages/providers/supabase/src/common/whereClause.ts

import { DoNotDevError, ERROR_CODES } from '@donotdev/core';

/** The PostgREST filter builder methods a where clause is applied with. */
export interface WhereClauseBuilder {
  eq(column: string, value: unknown): WhereClauseBuilder;
  neq(column: string, value: unknown): WhereClauseBuilder;
  gt(column: string, value: unknown): WhereClauseBuilder;
  gte(column: string, value: unknown): WhereClauseBuilder;
  lt(column: string, value: unknown): WhereClauseBuilder;
  lte(column: string, value: unknown): WhereClauseBuilder;
  in(column: string, values: unknown[]): WhereClauseBuilder;
  not(column: string, operator: string, value: unknown): WhereClauseBuilder;
  contains(column: string, value: unknown): WhereClauseBuilder;
  overlaps(column: string, value: unknown[]): WhereClauseBuilder;
}

/**
 * PostgREST list literal for `not(col, 'in', …)`: `("a","b")`. `.not()` serializes its
 * value verbatim (`not.in.a,b` without parentheses is rejected by PostgREST), unlike
 * `.in()`, which formats the list itself. Values are double-quoted so commas and
 * parentheses inside a value stay literal.
 */
function postgrestList(values: readonly unknown[]): string {
  return `(${values.map((v) => JSON.stringify(String(v))).join(',')})`;
}

/**
 * Applies one where clause to a PostgREST query. The single mapping of
 * `CrudOperator` onto the PostgREST builder, shared by the CRUD adapter and the
 * Edge Functions (list, aggregate, entity store).
 *
 * - `in` / `not-in` accept a scalar (a one-item list).
 * - `array-contains` matches rows whose array column holds the value.
 * - `array-contains-any` matches rows whose array column holds any of the values (`&&`).
 *
 * @param query - PostgREST filter builder
 * @param column - Backend (snake_case) column name
 * @param operator - A `CrudOperator` (`==`, `!=`, `<`, `in`, `not-in`, `array-contains`, …)
 * @param value - Operand of the clause
 * @returns The builder with the clause applied
 * @throws DoNotDevError `invalid-argument` on an unknown operator, or `array-contains-any` with an empty list
 *
 * @example
 * ```ts
 * q = applyWhereClause(q, 'status', 'not-in', ['draft', 'deleted']);
 * ```
 */
export function applyWhereClause<Q extends WhereClauseBuilder>(
  query: Q,
  column: string,
  operator: string,
  value: unknown
): Q {
  const q: WhereClauseBuilder = query;
  const list = Array.isArray(value) ? value : [value];
  switch (operator) {
    case '==':
      return q.eq(column, value) as Q;
    case '!=':
      return q.neq(column, value) as Q;
    case '>':
      return q.gt(column, value) as Q;
    case '>=':
      return q.gte(column, value) as Q;
    case '<':
      return q.lt(column, value) as Q;
    case '<=':
      return q.lte(column, value) as Q;
    case 'in':
      return q.in(column, list) as Q;
    case 'not-in':
      return q.not(column, 'in', postgrestList(list)) as Q;
    case 'array-contains':
      return q.contains(column, list) as Q;
    case 'array-contains-any':
      if (list.length === 0) {
        throw new DoNotDevError(
          `array-contains-any on '${column}' requires a non-empty list`,
          ERROR_CODES.INVALID_ARGUMENT,
          { context: { operator, column } }
        );
      }
      return q.overlaps(column, list) as Q;
    default:
      throw new DoNotDevError(
        `Unsupported where operator "${String(operator)}" on '${column}'`,
        ERROR_CODES.INVALID_ARGUMENT,
        { context: { operator, column } }
      );
  }
}
