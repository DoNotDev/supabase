// packages/providers/supabase/src/enforcement/__tests__/sql-generator.readRules.test.ts
// Generated read rules: read conditions (`access.readWhen`) AND-ed into the select policy,
// framework indexes of the rule columns, mirror fields (`mirror: { of, field }`: triggers,
// reconcile, stale trigger drop) and their cross-entity checks. Database behaviour of the same
// SQL: db/readRules.test.sql and the read contract (run.sh, docker).

import { beforeAll, describe, expect, it } from 'vitest';

import { defineEntity } from '@donotdev/core/server';
import type { EntityAccessDescriptor, EnforcementRules } from '@donotdev/core/server';
import {
  readBrandEntity,
  readCampaignEntity,
  readCampaignItemEntity,
  readNoticeEntity,
  readOrderEntity,
  readOrderLineEntity,
  readPairingEntity,
  readProductEntity,
} from '@dndev/test-entities';

import { SqlGenerator } from '../sql-generator';
import { mirrorsOf, readConditionsSql } from '../sqlReadRules';
import { testReport, testRules } from './testRules';

let core: EnforcementRules;
beforeAll(() => {
  core = testRules();
});

type Internals = { buildRlsSql(table: string, access: EntityAccessDescriptor): string };
const generator = (): SqlGenerator => new SqlGenerator(testReport());
const rls = (table: string, entity: unknown): string =>
  (generator() as unknown as Internals).buildRlsSql(table, core.describeEntity(entity).access);
const selectUsing = (sql: string): string => /FOR SELECT USING \((.*)\);\n/.exec(sql)?.[1] ?? '';

const HIDDEN = "status NOT IN ('draft', 'deleted')";
const ADMIN = "(auth.jwt()->'app_metadata'->>'role') IN ('admin', 'super')";
const PARIS = "(now() AT TIME ZONE 'Europe/Paris')::date";
const ALL = [
  readBrandEntity,
  readCampaignEntity,
  readCampaignItemEntity,
  readNoticeEntity,
  readOrderEntity,
  readOrderLineEntity,
  readPairingEntity,
  readProductEntity,
];

describe('read conditions in the select policy', () => {
  it('AND-ed with the hidden statuses; owners read theirs outside them', () => {
    expect(selectUsing(rls('read_notices', readNoticeEntity))).toBe(
      `(((${HIDDEN} AND starts_on <= ${PARIS} AND ends_on >= ${PARIS} AND published_at <= now()) OR ${ADMIN})) OR created_by_id::text = (SELECT auth.uid()::text)`
    );
  });

  it('a mirror condition; with a row rule on top of the read role', () => {
    expect(selectUsing(rls('read_products', readProductEntity))).toBe(`((${HIDDEN} AND brand_status = 'available') OR ${ADMIN})`);
    expect(selectUsing(rls('read_campaign_items', readCampaignItemEntity))).toBe(
      `(auth.uid() IS NOT NULL) AND ((${HIDDEN} AND public.dndev_passes_auth(rule_required, NULL, rule_tier) AND campaign_status = 'available') OR ${ADMIN})`
    );
  });

  it('the header names the conditions; the policy without them is a claimed shape', () => {
    const sql = rls('read_products', readProductEntity);
    expect(sql).toContain("-- Access rules: read=guest, create=user, update=admin, delete=admin, readWhen=brand_status = 'available'");
    const claim = /dndev_claim_policy\([^,]+, 'read_products_select', 'SELECT', '(.*)'::jsonb\);/.exec(sql)?.[1];
    const shapes = JSON.parse(claim!.replace(/''/g, "'")) as { using: string }[];
    expect(shapes.map((shape) => shape.using)).toContain(`(${HIDDEN} OR ${ADMIN})`);
  });

  it('operands: literals of each kind, the instant, the day in a zone', () => {
    expect(
      readConditionsSql(
        [
          { field: 'label', operator: '==', value: "it's" },
          { field: 'rank', operator: '>', value: 2.5 },
          { field: 'active', operator: '==', value: true },
          { field: 'publishedAt', operator: '<=', value: { now: 'instant' } },
          { field: 'endsOn', operator: '>=', value: { now: 'date', timeZone: 'Asia/Seoul' } },
        ],
        'X'
      )
    ).toBe(
      "label = 'it''s' AND rank > 2.5 AND active = TRUE AND published_at <= now() AND ends_on >= (now() AT TIME ZONE 'Asia/Seoul')::date"
    );
    expect(readConditionsSql([], 'X')).toBeNull();
  });
});

describe('mirror fields in the entity SQL', () => {
  const sql = (): string => generator().wholeSql(ALL, ALL, core, undefined);

  it('pull and push triggers per mirror, reconcile, after the editable guards', () => {
    const out = sql();
    expect(out).toContain(
      "CREATE TRIGGER read_products_mirror_brand_status\n  BEFORE INSERT OR UPDATE ON public.\"read_products\"\n  FOR EACH ROW\n  EXECUTE PROCEDURE public.dndev_mirror_pull('brand_status', 'brand_id', 'read_brands', 'status');"
    );
    expect(out).toContain(
      "CREATE TRIGGER read_brands_mirror_read_products_brand_status\n  AFTER UPDATE OF status OR DELETE ON public.\"read_brands\"\n  FOR EACH ROW\n  EXECUTE PROCEDURE public.dndev_mirror_push('read_products', 'brand_status', 'brand_id', 'status');"
    );
    expect(out).toContain(
      'UPDATE public."read_products" c SET brand_status = p.status FROM public."read_brands" p WHERE p.id = c.brand_id AND c.brand_status IS DISTINCT FROM p.status;'
    );
    // Two mirrors on one entity, an owner field through a mirror
    expect(out).toContain('read_pairings_mirror_brand_status');
    expect(out).toContain('read_products_mirror_read_pairings_product_status');
    expect(out).toContain("public.dndev_mirror_pull('order_user_id', 'order_id', 'read_orders', 'user_id')");
    expect(out.indexOf('CREATE TRIGGER read_products_mirror_brand_status')).toBeGreaterThan(
      out.indexOf('CREATE TRIGGER read_products_editable_guard')
    );
    expect(out).toMatch(/CREATE OR REPLACE FUNCTION public\.dndev_mirror_pull\(\)[\s\S]*SECURITY DEFINER\nSET search_path = ''/);
    expect(out).toMatch(/CREATE OR REPLACE FUNCTION public\.dndev_mirror_push\(\)[\s\S]*SECURITY DEFINER\nSET search_path = ''/);
  });

  it('indexes the condition and reference columns; drops stale mirror triggers of every entity', () => {
    const out = sql();
    expect(out).toContain('CREATE INDEX IF NOT EXISTS read_products_brand_status_rule_idx ON public."read_products" (brand_status);');
    expect(out).toContain('CREATE INDEX IF NOT EXISTS read_products_brand_id_rule_idx ON public."read_products" (brand_id);');
    expect(out).toContain('CREATE INDEX IF NOT EXISTS read_notices_ends_on_rule_idx ON public."read_notices" (ends_on);');
    expect(out).toContain("'read_order_lines.read_order_lines_mirror_order_user_id'");
  });

  it('--only: the selected entities\' mirrors; the stale drop keeps every entity\'s', () => {
    const only = generator().wholeSql(ALL, [readBrandEntity], core, ['read_brands']);
    expect(only).not.toContain('CREATE TRIGGER read_products_mirror_brand_status');
    expect(only).toContain("'read_products.read_products_mirror_brand_status'");
  });

  it('no mirror: no mirror function', () => {
    expect(generator().wholeSql([readNoticeEntity], [readNoticeEntity], core, undefined)).not.toContain('dndev_mirror_pull()');
  });
});

describe('mirror checks once every entity is known', () => {
  const describe_ = (entity: unknown) => core.describeEntity(entity);
  const parent = defineEntity({
    name: 'Parent',
    collection: 'mirror_parents',
    access: { read: 'admin' },
    fields: {
      code: { name: 'code', label: 'code', type: 'text', visibility: 'admin' },
      rank: { name: 'rank', label: 'rank', type: 'number', visibility: 'guest' },
    },
  });
  const child = (field: string, extra: Record<string, unknown> = {}, access: Record<string, unknown> = {}) =>
    defineEntity({
      name: 'Child',
      collection: 'mirror_children',
      access: { read: 'guest', ...access },
      fields: {
        parentId: { name: 'parentId', label: 'parentId', type: 'reference', visibility: 'guest', validation: { reference: 'mirror_parents' } },
        copy: { name: 'copy', label: 'copy', type: 'text', visibility: 'guest', mirror: { of: 'parentId', field }, ...extra },
      },
    });

  it('the source entity and field exist', () => {
    expect(() => mirrorsOf([child('code')], [child('code')], describe_)).toThrow(
      "Child.copy: mirror of mirror_parents.code: no entity of the app has the collection 'mirror_parents'."
    );
    expect(() => mirrorsOf([child('ghost')], [parent], describe_)).toThrow("'ghost' is not a field of Parent.");
  });

  it('same value kind', () => {
    expect(() => mirrorsOf([child('rank')], [parent], describe_)).toThrow('the mirror holds text, the source number');
  });

  it('no leak: a guest-visible copy of a field only admins read is refused, unless pinned without owners', () => {
    expect(() => mirrorsOf([child('code')], [parent], describe_)).toThrow(
      "Child.copy: mirror of mirror_parents.code: visibility 'guest' shows it to more callers than read the source"
    );
    // status: read with the row, by the parent's readers (admins here)
    expect(() => mirrorsOf([child('status')], [parent], describe_)).toThrow('shows it to more callers');
    const pinned = child('status', {}, { readWhen: [{ field: 'copy', operator: '==', value: 'available' }] });
    expect(mirrorsOf([pinned], [parent], describe_)).toHaveLength(1);
    const owned = defineEntity({
      name: 'Owned',
      collection: 'mirror_owned',
      access: { read: 'guest', readWhen: [{ field: 'copy', operator: '==', value: 'available' }] },
      ownership: { ownerFields: ['createdById'] },
      fields: {
        parentId: { name: 'parentId', label: 'parentId', type: 'reference', visibility: 'guest', validation: { reference: 'mirror_parents' } },
        copy: { name: 'copy', label: 'copy', type: 'text', visibility: 'guest', mirror: { of: 'parentId', field: 'status' } },
      },
    });
    expect(() => mirrorsOf([owned], [parent], describe_)).toThrow('shows it to more callers');
    expect(mirrorsOf([child('code', { visibility: 'admin' })], [parent], describe_)).toHaveLength(1);
  });

  it('the source is not itself a mirror', () => {
    expect(() => mirrorsOf([readPairingEntity], [readPairingEntity, readBrandEntity, readProductEntity], describe_)).not.toThrow();
    const grandChild = defineEntity({
      name: 'GrandChild',
      collection: 'mirror_grand',
      access: { read: 'guest' },
      fields: {
        productId: { name: 'productId', label: 'productId', type: 'reference', visibility: 'guest', validation: { reference: 'read_products' } },
        brandStatus: { name: 'brandStatus', label: 'brandStatus', type: 'text', visibility: 'guest', mirror: { of: 'productId', field: 'brandStatus' } },
      },
    });
    expect(() => mirrorsOf([grandChild], [readProductEntity], describe_)).toThrow('the source is itself a mirror');
  });
});
