// packages/providers/supabase/src/enforcement/__tests__/storageSql.test.ts
// Storage rules SQL from upload fields. Database behaviour: db/storage.test.sql (run.sh). From
// entity files: tooling's enforcement-generator.test.ts.

import { describe, it, expect } from 'vitest';

import { combineBucketRules, storageSql, type StorageField } from '../storageSql';

const field = (where: string, bucket: string, maxBytes: number, mimeTypes: string[] | null, level: number, role: string): StorageField => ({
  where,
  rule: { bucket, maxBytes, mimeTypes },
  writer: { level, role },
});

describe('combineBucketRules', () => {
  it('one rule per bucket: union of types, largest size, lowest writer (public: writer selects)', () => {
    const rules = combineBucketRules([
      field('A.pictures', 'apartments', 3_317_760, ['image/webp'], 2, 'admin'),
      field('B.cover', 'apartments', 14_400_000, ['image/webp', 'application/pdf'], 1, 'user'),
      field('C.report', 'uploads', 5_000_000, ['application/pdf'], 2, 'admin'),
    ]);
    expect(rules).toEqual([
      {
        bucket: 'apartments',
        maxBytes: 14_400_000,
        mimeTypes: ['application/pdf', 'image/webp'],
        writer: { level: 1, role: 'user' },
        selector: { level: 1, role: 'user' },
        fields: ['A.pictures', 'B.cover'],
      },
      {
        bucket: 'uploads',
        maxBytes: 5_000_000,
        mimeTypes: ['application/pdf'],
        writer: { level: 2, role: 'admin' },
        selector: { level: 2, role: 'admin' },
        fields: ['C.report'],
      },
    ]);
  });

  it('a field that takes any type opens the bucket to any type', () => {
    const [rule] = combineBucketRules([
      field('A.pictures', 'apartments', 3_317_760, ['image/webp'], 2, 'admin'),
      field('A.documents', 'apartments', 26_214_400, null, 2, 'admin'),
    ]);
    expect(rule?.mimeTypes).toBeNull();
    expect(rule?.maxBytes).toBe(26_214_400);
  });
});

describe('storageSql', () => {
  const sql = storageSql(
    combineBucketRules([field('A.pictures', 'apartments', 3_317_760, ['image/webp'], 2, 'admin')]),
    (role) => `role_is_${role}`
  );

  it('upserts the bucket: public, limit, types', () => {
    expect(sql).toContain(
      "VALUES ('apartments', 'apartments', true, 3317760, ARRAY['image/webp']::text[])\nON CONFLICT (id) DO UPDATE SET"
    );
  });

  it('claims, drops and creates the four marked policies for the writer role', () => {
    for (const suffix of ['select', 'insert', 'update', 'delete']) {
      expect(sql).toContain(`SELECT public.dndev_claim_policy('storage.objects'::regclass, 'apartments_upload_${suffix}'`);
      expect(sql).toContain(`DROP POLICY IF EXISTS "apartments_upload_${suffix}" ON storage.objects;`);
      expect(sql).toContain(`COMMENT ON POLICY "apartments_upload_${suffix}" ON storage.objects IS 'dndev:policy';`);
    }
    expect(sql).toContain(
      `CREATE POLICY "apartments_upload_insert" ON storage.objects\n  FOR INSERT WITH CHECK (bucket_id = 'apartments' AND (role_is_admin));`
    );
    expect(sql).toContain(
      `CREATE POLICY "apartments_upload_delete" ON storage.objects\n  FOR DELETE USING (bucket_id = 'apartments' AND (role_is_admin));`
    );
  });

  it('drops stale generated storage policies and warns on hand-written ones', () => {
    expect(sql).toContain("IF NOT p.polname = ANY (ARRAY['apartments_upload_select', 'apartments_upload_insert', 'apartments_upload_update', 'apartments_upload_delete']::name[]) THEN");
    expect(sql).toContain("RAISE WARNING 'dndev: storage.objects policy % (written by hand) also grants access to bucket %");
  });

  it('writes nothing without upload fields', () => {
    expect(storageSql([], (role) => role)).toBe('');
  });
});
