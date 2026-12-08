import { beforeAll, describe, expect, it } from 'vitest';


import { testReport, testRules } from './testRules';
import type { EnforcementRules } from '@donotdev/core/server';
import { SqlGenerator, auditFieldsFunctionSql } from '../sql-generator';
import { brandEntity, checkedProductEntity, productCostEntity, productOfferEntity, sqlColumnKindsEntity } from '@dndev/test-entities';

let core: EnforcementRules;
beforeAll(async () => {
  core = testRules();
});

// The shared brand: name, images, a translated description.
const entity = brandEntity;

const generator = (): { buildTableSql(e: unknown, c: EnforcementRules): string; buildChecksSql(e: unknown, c: EnforcementRules): string } =>
  new SqlGenerator(testReport()) as unknown as {
    buildTableSql(e: unknown, c: EnforcementRules): string;
    buildChecksSql(e: unknown, c: EnforcementRules): string;
  };

// buildTableSql is the unit that turns an entity into table DDL.
const tableSql = (e: unknown): string => generator().buildTableSql(e, core);

describe('SqlGenerator table SQL', () => {
  it('adds columns that are missing on an existing table', () => {
    const sql = tableSql(entity);
    expect(sql).toContain('CREATE TABLE IF NOT EXISTS "brands"');
    expect(sql).toMatch(/ALTER TABLE "brands" ADD COLUMN IF NOT EXISTS name \w+;/);
    expect(sql).toMatch(/ALTER TABLE "brands" ADD COLUMN IF NOT EXISTS images \w+;/);
    expect(sql).toContain(
      `ALTER TABLE "brands" ADD COLUMN IF NOT EXISTS status text NOT NULL DEFAULT 'available';`
    );
  });

  it('never re-adds the primary key', () => {
    expect(tableSql(entity)).not.toContain('ADD COLUMN IF NOT EXISTS id ');
  });

  it('adds missing columns before setting defaults on them', () => {
    const sql = tableSql(entity);
    expect(sql.indexOf('ADD COLUMN IF NOT EXISTS status')).toBeLessThan(
      sql.indexOf('ALTER COLUMN status SET DEFAULT')
    );
  });

  it('sets a default only on a column that has none, so an app default survives every apply', () => {
    const sql = tableSql(entity);
    expect(sql).not.toMatch(/^ALTER TABLE [^\n]* ALTER COLUMN status SET DEFAULT/m);
    expect(sql).toMatch(
      /DO \$\$ BEGIN IF NOT EXISTS \(SELECT 1 FROM pg_catalog\.pg_attrdef [^\n]*a\.attname = 'status'\) THEN ALTER TABLE [^\n]* ALTER COLUMN status SET DEFAULT 'available'; END IF; END \$\$;/
    );
  });

  it('adds a jsonb companion column for translated fields only', () => {
    const sql = tableSql(entity);
    expect(sql).toContain(
      `ALTER TABLE "brands" ADD COLUMN IF NOT EXISTS description_i18n jsonb NOT NULL DEFAULT '{}'::jsonb;`
    );
    expect(sql).not.toContain('name_i18n');
  });
});

describe('SqlGenerator column types from the descriptor kind', () => {
  it('maps kinds: ref → uuid, json kinds → jsonb, integer schema → integer', async () => {
    const sql = tableSql(
      sqlColumnKindsEntity
    );
    expect(sql).toContain('ADD COLUMN IF NOT EXISTS owner_ref uuid;');
    expect(sql).toContain('ADD COLUMN IF NOT EXISTS photo jsonb;');
    expect(sql).toContain('ADD COLUMN IF NOT EXISTS tags jsonb;');
    expect(sql).toContain('ADD COLUMN IF NOT EXISTS rooms integer;');
    expect(sql).toContain('ADD COLUMN IF NOT EXISTS week text;');
    expect(sql).toContain('ADD COLUMN IF NOT EXISTS opens_at time;');
    // Existing columns are never altered
    expect(sql).not.toMatch(/ALTER COLUMN \w+ (SET DATA )?TYPE/);
  });

  it('fails loud on a custom type without value shape', () => {
    expect(() =>
      tableSql({
        name: 'Apartment',
        collection: 'apartments',
        fields: { district: { name: 'district', label: 'District', type: 'paris-district', visibility: 'admin' } },
      })
    ).toThrow(/Apartment\.district/);
  });
});

describe('SqlGenerator CHECK constraints', () => {
  it('emits NOT VALID, idempotent DO blocks after the tables, never dropping a validated one', () => {
    const sql = generator().buildChecksSql(
      checkedProductEntity,
      core
    );
    expect(sql).toContain('-- checked_products_name_required (required)');
    expect(sql).toContain("CHECK (%s) NOT VALID");
    expect(sql).toContain('pg_get_constraintdef');
    expect(sql).toContain('is validated and differs from the entity: kept (never dropped)');
    expect(sql).not.toMatch(/\b(DELETE FROM|UPDATE "?checked_products"? SET|VALIDATE CONSTRAINT)\b/);
  });
});

describe('SqlGenerator audit trigger (creation metadata)', () => {
  const sql = auditFieldsFunctionSql('set_audit_fields');

  it('runs as the statement role: SECURITY INVOKER, never DEFINER', () => {
    expect(sql).toContain('CREATE OR REPLACE FUNCTION set_audit_fields()');
    expect(sql).toContain('LANGUAGE plpgsql SECURITY INVOKER;');
    expect(sql).not.toContain('SECURITY DEFINER');
  });

  it('direct PostgREST writes (anon / authenticated): stamped on INSERT, locked on UPDATE', () => {
    expect(sql).toContain("IF current_user IN ('anon', 'authenticated') THEN");
    expect(sql).toMatch(
      /IF TG_OP = 'INSERT' THEN\s+NEW\.created_by_id = auth\.uid\(\);\s+NEW\.created_at = now\(\);\s+ELSE\s+NEW\.created_by_id = OLD\.created_by_id;\s+NEW\.created_at = OLD\.created_at;/
    );
  });

  it('trusted roles keep their attribution; updated_by_id always auth.uid()', () => {
    expect(sql).toMatch(
      /ELSIF TG_OP = 'INSERT' THEN\s+NEW\.created_by_id = COALESCE\(NEW\.created_by_id, auth\.uid\(\)\);/
    );
    expect(sql).toMatch(/END IF;\s+NEW\.updated_by_id = auth\.uid\(\);\s+RETURN NEW;/);
  });

  it('per-table migration uses the same function body', () => {
    const perTable = (
      generator() as unknown as { buildTriggerSqlPerTable(t: string): string }
    ).buildTriggerSqlPerTable('brands');
    expect(perTable).toContain(auditFieldsFunctionSql('set_audit_fields_brands'));
    expect(perTable).toContain('EXECUTE PROCEDURE set_audit_fields_brands();');
  });
});

describe('SqlGenerator anon column privileges (guest-readable entities)', () => {
  type Grants = { buildAnonGrantsSql(e: unknown, c: EnforcementRules): string; warnRestrictedFields(e: unknown, c: EnforcementRules): string | null };
  const g = (): Grants => new SqlGenerator(testReport()) as unknown as Grants;

  it('anon selects id, status, created_at, updated_at and the guest fields (with their i18n companion) only', () => {
    expect(g().buildAnonGrantsSql(brandEntity, core)).toBe(
      [
        '-- Guest column privileges for brands: anon reads the guest-visible columns only',
        'REVOKE SELECT ON "brands" FROM anon;',
        'GRANT SELECT (id, status, created_at, updated_at, name, images, description, description_i18n) ON "brands" TO anon;',
      ].join('\n')
    );
  });

  it('a guest-readable entity without guest fields: the base columns only', () => {
    expect(g().buildAnonGrantsSql(productOfferEntity, core)).toContain('GRANT SELECT (id, status, created_at, updated_at) ON "product_offers" TO anon;');
  });

  it('no grant change when guests cannot read the entity', () => {
    expect(g().buildAnonGrantsSql(productCostEntity, core)).toBe('');
  });

  it('warns on fields above user visibility when non-admins read the rows', () => {
    expect(g().warnRestrictedFields(productOfferEntity, core)).toBe(
      'ProductOffer: productId (admin), price (admin) readable by row owners via direct API; DB enforces rows only (and guest columns for anon).'
    );
    expect(g().warnRestrictedFields(brandEntity, core)).toBeNull();
    // admins only read the rows: nothing leaks to a non-admin
    expect(g().warnRestrictedFields(productCostEntity, core)).toBeNull();
  });
});
