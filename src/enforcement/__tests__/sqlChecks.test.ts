// packages/providers/supabase/src/enforcement/__tests__/sqlChecks.test.ts

import * as v from 'valibot';
import { beforeAll, describe, expect, it } from 'vitest';


import { testReport, testRules } from './testRules';
import type { EnforcementRules } from '@donotdev/core/server';
import { buildEntityChecks, checkConstraintSql } from '../sqlChecks';
import { checkedProductEntity as product, namedGroupPatternEntity, ownedTaskEntity } from '@dndev/test-entities';

let core: EnforcementRules;
beforeAll(async () => {
  core = testRules();
});


const checks = () => buildEntityChecks(product, core.describeEntity(product), core.hiddenStatuses);
const byName = () => new Map(checks().map((c) => [c.name, c]));
const expr = (name: string, i = 0) => byName().get(name)?.variants[i]?.expr;

describe('status values (an entity that declares its status rule)', () => {
  it('a status CHECK of the framework statuses and the entity\'s own; none without a declared rule', () => {
    const tasks = buildEntityChecks(ownedTaskEntity, core.describeEntity(ownedTaskEntity), core.hiddenStatuses);
    const status = tasks.find((c) => c.name === 'owned_tasks_status_options');
    expect(status?.variants[0]?.expr).toMatch(/^status IN \('draft', 'available', 'deleted'.*'approved'\)$/);
    expect(checks().some((c) => c.column === 'status')).toBe(false);
  });
});

describe('buildEntityChecks (doc §5)', () => {
  it('names every constraint <table>_<column>_<rule>', () => {
    for (const c of checks()) expect(c.name).toBe(`${c.table}_${c.column}_${c.rule}`);
  });

  it('required: relaxed for HIDDEN_STATUSES, empty string only for text kinds', () => {
    expect(expr('checked_products_name_required', 0)).toBe(
      "status IN ('draft', 'deleted') OR (name IS NOT NULL AND name <> '')"
    );
    expect(byName().get('checked_products_name_required')!.variants[0]!.types).toEqual(['text', 'character varying']);
    expect(expr('checked_products_name_required', 1)).toBe("status IN ('draft', 'deleted') OR name IS NOT NULL");
    expect(expr('checked_products_price_required')).toBe("status IN ('draft', 'deleted') OR price IS NOT NULL");
  });

  it('length, pattern (translated), tel default pattern', () => {
    expect(expr('checked_products_name_length')).toBe('name IS NULL OR (char_length(name) >= 2 AND char_length(name) <= 80)');
    expect(expr('checked_products_sku_pattern')).toBe("sku IS NULL OR (sku ~ '^[A-Z]{3}-[0-9]+$')");
    expect(expr('checked_products_phone_pattern')).toMatch(/^phone IS NULL OR \(phone ~ '\^\(\?:\\\+\[1-9\]/);
  });

  it('no SQL twin for email and validation.schema internals', () => {
    const names = [...byName().keys()];
    expect(names.filter((n) => n.startsWith('checked_products_email_'))).toEqual(['checked_products_email_required']);
    expect(names.filter((n) => n.startsWith('checked_products_custom_'))).toEqual([]);
    // rooms: schema → kind integer only (no range from validation.min: the schema decides the value)
    expect(names.filter((n) => n.startsWith('checked_products_rooms_'))).toEqual(['checked_products_rooms_integer']);
    expect(expr('checked_products_rooms_integer')).toBe('rooms IS NULL OR rooms = trunc(rooms)');
  });

  it('static options and multiselect', () => {
    expect(expr('checked_products_kind_options')).toBe("kind IS NULL OR kind IN ('a', 'b''c')");
    expect(expr('checked_products_tags_options')).toBe(`tags IS NULL OR tags <@ '["x"]'::jsonb`);
  });

  it('numeric range', () => {
    expect(expr('checked_products_weight_range')).toBe('weight IS NULL OR (weight >= 0 AND weight <= 500)');
  });

  it('json kind: jsonb_typeof from the value shape', () => {
    expect(expr('checked_products_tags_json')).toBe("tags IS NULL OR jsonb_typeof(tags) IN ('array')");
    expect(expr('checked_products_price_json')).toBe("price IS NULL OR jsonb_typeof(price) IN ('object')");
    expect(expr('checked_products_photo_json')).toBe("photo IS NULL OR jsonb_typeof(photo) IN ('object', 'string')");
    expect(expr('checked_products_meta_json')).toBe("meta IS NULL OR jsonb_typeof(meta) IN ('object')");
    expect(expr('checked_products_lines_json')).toBe("lines IS NULL OR jsonb_typeof(lines) IN ('array')");
  });

  it('unsupported pattern syntax fails the generation, naming entity.field', () => {
    const bad = namedGroupPatternEntity;
    expect(() => buildEntityChecks(bad, core.describeEntity(bad), core.hiddenStatuses)).toThrow(/Bad\.code.*named group/);
  });
});

describe('checkConstraintSql', () => {
  it('chooses the expression by column type, adds NOT VALID, compares definitions, keeps validated ones', () => {
    const sql = checkConstraintSql(byName().get('checked_products_name_required')!);
    expect(sql).toContain("IF col_type = ANY (ARRAY['text', 'character varying']) THEN");
    expect(sql).toContain('ELSE\n    expr := $dndev_expr$status IN');
    expect(sql).toContain("EXECUTE format('ALTER TABLE %I ADD CONSTRAINT %I CHECK (%s) NOT VALID', 'checked_products', 'checked_products_name_required', expr);");
    expect(sql).toContain("regexp_replace(existing, ' NOT VALID$', '') = regexp_replace(wanted, ' NOT VALID$', '')");
    expect(sql).toContain('ELSIF is_validated THEN');
    expect(sql).not.toMatch(/DELETE|UPDATE |VALIDATE CONSTRAINT|TRUNCATE/);
  });

  it('skips a column whose type cannot hold the rule', () => {
    const sql = checkConstraintSql(byName().get('checked_products_price_json')!);
    expect(sql).toContain("IF col_type = ANY (ARRAY['jsonb']) THEN");
    expect(sql).toContain('cannot hold the rule');
  });
});
