// packages/providers/supabase/src/enforcement/storageSql.ts

/**
 * @fileoverview Storage rules SQL (Supabase)
 * @description Bucket limits and storage.objects policies generated from the entities'
 * upload fields: what each field may store and whether its bucket is private comes from
 * `uploadStorageOf` (@donotdev/core, the rule the browser upload follows), who may write and
 * read from the entity descriptor (the role check of the table policies). Fields sharing a
 * bucket get one combined rule. Part of the entity migration (`dn generate sql`,
 * `dn setup supabase`, `dn deploy`); `uploadStorageOf` comes with the app's rules
 * (`EnforcementRules`).
 *
 * @version 0.1.0
 * @since 0.3.16
 * @author AMBROISE PARK Consulting
 */

import type { EnforcedUploadRule, EnforcedUploadRuleOf } from '@donotdev/core/server';

import { ENFORCEMENT_ERROR_CODES, EnforcementError } from './errors';
import { sqlText } from './sqlChecks';
import { FRAMEWORK_MARKER, POLICY_MARKER } from './sqlMarker';

/** Storage rule of one upload field (`UploadStorageRule` of @donotdev/core, contract shape). */
export type UploadStorageRule = EnforcedUploadRule;

/** `uploadStorageOf` of @donotdev/core: a field's storage rule, null without uploads. */
export type UploadStorageOf = EnforcedUploadRuleOf;

/** Role that may write (or read) a field's files: its level in the role hierarchy and its name. */
export interface StorageWriter {
  level: number;
  role: string;
}

/** Role that may read a private field's files (signed URLs): same shape as a writer. */
export type StorageReader = StorageWriter;

/** One upload field of an entity, with its storage rule, its lowest writer and its reader. */
export interface StorageField {
  /** `Entity.field` */
  where: string;
  rule: UploadStorageRule;
  writer: StorageWriter;
  /** Private files only: the lowest role that sees the field (signed URLs); null when public */
  reader: StorageReader | null;
}

/** Combined rule of a bucket ({@link combineBucketRules}). */
export interface BucketRule {
  bucket: string;
  /** Private bucket (`public = false`, signed URLs); every field of the bucket agrees */
  private: boolean;
  /** Largest stored file: the largest of its fields */
  maxBytes: number;
  /** Stored types: the union of its fields', null (any type) when one field takes any */
  mimeTypes: readonly string[] | null;
  /** Lowest role that writes one of its fields */
  writer: StorageWriter;
  /**
   * Who may SELECT its objects: public buckets, the writer (public reads go through the
   * permanent URL, SELECT only serves upsert and delete); private buckets, the lowest of
   * its readers and its writer (a signed URL is created by the reader, uploads need SELECT)
   */
  selector: StorageWriter;
  /** Its fields (`Entity.field`), for the SQL comment */
  fields: readonly string[];
}

/** Commands of the generated storage.objects policies, with their policy name suffix. */
const COMMANDS = [
  ['SELECT', 'select'],
  ['INSERT', 'insert'],
  ['UPDATE', 'update'],
  ['DELETE', 'delete'],
] as const;

/** First line of the storage rules SQL (callers detect that the script has some). */
export const STORAGE_RULES_HEADER =
  '-- Storage rules of the upload fields (bucket limits, storage.objects policies), from the entities';

/**
 * Read query: the hand-written storage.objects policies (no marker) that name a bucket with
 * generated policies, as `{ policy, bucket }` rows. They stay after the apply and still grant
 * what they grant; `dn deploy` reports them (the apply's WARNINGs do not reach the
 * Management API caller).
 */
export const HAND_WRITTEN_STORAGE_POLICIES_SQL = `SELECT h.polname::text AS policy, g.bucket
  FROM (SELECT DISTINCT left(polname, length(polname) - length('_upload_insert')) AS bucket
          FROM pg_catalog.pg_policy
         WHERE polrelid = 'storage.objects'::regclass
           AND polname LIKE '%\\_upload\\_insert'
           AND coalesce(pg_catalog.obj_description(oid, 'pg_policy'), '') LIKE '${FRAMEWORK_MARKER}%') g
  JOIN pg_catalog.pg_policy h
    ON h.polrelid = 'storage.objects'::regclass
   AND coalesce(pg_catalog.obj_description(h.oid, 'pg_policy'), '') NOT LIKE '${FRAMEWORK_MARKER}%'
   AND position(quote_literal(g.bucket) IN
         coalesce(pg_catalog.pg_get_expr(h.polqual, h.polrelid), '') || ' ' ||
         coalesce(pg_catalog.pg_get_expr(h.polwithcheck, h.polrelid), '')) > 0
 ORDER BY g.bucket, h.polname`;

/** Row of {@link HAND_WRITTEN_STORAGE_POLICIES_SQL}. */
export interface HandWrittenStoragePolicy {
  policy: string;
  bucket: string;
}

/** Report line of a hand-written storage policy on a generated bucket. */
export function handWrittenStoragePolicyWarning({ policy, bucket }: HandWrittenStoragePolicy): string {
  return `Storage: hand-written policy "${policy}" on storage.objects also grants access to bucket ${bucket}, on top of the generated ${bucket}_upload_* policies. Drop it if the generated rule replaces it: DROP POLICY "${policy}" ON storage.objects;`;
}

/** Postgres identifier length limit (policy names). */
const MAX_IDENTIFIER = 63;

/** The lower of roles (by level). */
function lowest(roles: readonly StorageWriter[]): StorageWriter {
  return roles.reduce((low, r) => (r.level < low.level ? r : low));
}

/**
 * One rule per bucket from its fields: the union of their types (any type when one
 * field takes any), the largest of their sizes, the lowest of their writer roles, the
 * lowest of their reader roles (private buckets).
 *
 * @param fields - Upload fields of every entity
 * @returns The bucket rules, by bucket name
 * @throws EnforcementError when fields sharing a bucket disagree on `fieldSpecific.private`
 */
export function combineBucketRules(fields: readonly StorageField[]): BucketRule[] {
  const byBucket = new Map<string, StorageField[]>();
  for (const field of fields) {
    byBucket.set(field.rule.bucket, [...(byBucket.get(field.rule.bucket) ?? []), field]);
  }
  return [...byBucket.entries()]
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([bucket, members]) => {
      const isPrivate = members[0]!.rule.private;
      if (members.some((m) => m.rule.private !== isPrivate)) {
        const list = (priv: boolean) =>
          members.filter((m) => m.rule.private === priv).map((m) => m.where).join(', ');
        throw new EnforcementError(
          `Bucket '${bucket}' is both private (${list(true)}) and public (${list(false)}): a bucket is one or the other. Give the private fields their own fieldSpecific.bucket, or make them all agree on fieldSpecific.private.`,
          ENFORCEMENT_ERROR_CODES.GENERATION_ERROR
        );
      }
      const anyType = members.some((m) => m.rule.mimeTypes === null);
      const writer = lowest(members.map((m) => m.writer));
      const readers = members.flatMap((m) => (m.reader ? [m.reader] : []));
      return {
        bucket,
        private: isPrivate,
        maxBytes: Math.max(...members.map((m) => m.rule.maxBytes)),
        mimeTypes: anyType
          ? null
          : [...new Set(members.flatMap((m) => m.rule.mimeTypes ?? []))].sort(),
        writer,
        selector: isPrivate ? lowest([writer, ...readers]) : writer,
        fields: members.map((m) => m.where),
      };
    });
}

/** Policy name of a bucket's generated policy for one command. */
export function storagePolicyName(bucket: string, suffix: string): string {
  const name = `${bucket}_upload_${suffix}`;
  if (name.length > MAX_IDENTIFIER) {
    throw new EnforcementError(
      `Storage policy name ${name} is longer than ${MAX_IDENTIFIER} characters: shorten the bucket name '${bucket}' (fieldSpecific.bucket)`,
      ENFORCEMENT_ERROR_CODES.GENERATION_ERROR
    );
  }
  return name;
}

/**
 * Storage rules SQL of the buckets, re-runnable:
 *
 * - Bucket upserted by id: `public` true (the adapter serves public files by permanent URL)
 *   or false (private files, read through signed URLs), `file_size_limit`,
 *   `allowed_mime_types` (NULL: any type).
 * - INSERT / UPDATE / DELETE policies on storage.objects for the bucket, for the writer role
 *   (`roleCondition`, the table policies' role check); SELECT for the bucket's selector
 *   (public: the writer, as uploads upsert (SELECT + INSERT + UPDATE) and deletes need
 *   SELECT + DELETE, and public reads go through the public URL so nobody else lists the
 *   bucket; private: also the readers, who create the signed URLs). Same claim, marker and
 *   drop-create as the table policies: a hand-written policy of a generated name stops the
 *   migration.
 * - Generated (marked) storage.objects policies of a bucket no field names any more:
 *   dropped.
 * - Hand-written storage.objects policies naming a generated bucket stay (policies add up,
 *   so they still grant what they grant): one WARNING each, naming it.
 *
 * Needs `public.dndev_claim_policy` (`claimPolicyFunctionSql`) created before it.
 *
 * @param buckets - Combined bucket rules ({@link combineBucketRules})
 * @param roleCondition - SQL condition of a role (the table policies')
 * @returns The SQL, empty without buckets (an app with no upload field never touches storage)
 */
export function storageSql(
  buckets: readonly BucketRule[],
  roleCondition: (role: string) => string
): string {
  if (buckets.length === 0) return '';
  const owned = buckets.flatMap((b) => COMMANDS.map(([, suffix]) => storagePolicyName(b.bucket, suffix)));
  const parts: string[] = [STORAGE_RULES_HEADER];
  for (const rule of buckets) {
    const bucket = sqlText(rule.bucket);
    const types =
      rule.mimeTypes === null ? 'NULL' : `ARRAY[${rule.mimeTypes.map(sqlText).join(', ')}]::text[]`;
    const condition = `bucket_id = ${bucket} AND (${roleCondition(rule.writer.role)})`;
    const selectCondition = `bucket_id = ${bucket} AND (${roleCondition(rule.selector.role)})`;
    const policies = COMMANDS.map(([command, suffix]) => ({
      name: storagePolicyName(rule.bucket, suffix),
      command,
      using:
        command === 'INSERT' ? undefined : command === 'SELECT' ? selectCondition : condition,
      check: command === 'INSERT' || command === 'UPDATE' ? condition : undefined,
    }));
    const shape = (p: (typeof policies)[number]) =>
      JSON.stringify([{ ...(p.using && { using: p.using }), ...(p.check && { check: p.check }) }]);
    parts.push(`
-- Bucket ${rule.bucket} (${rule.private ? 'private: signed URLs' : 'public: permanent URLs'}): ${rule.fields.join(', ')}
-- Writers: ${rule.writer.role} and above;${rule.private ? ` readers: ${rule.selector.role} and above;` : ''} largest file ${rule.maxBytes} bytes; types ${rule.mimeTypes === null ? 'any' : rule.mimeTypes.join(', ')}
INSERT INTO storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
VALUES (${bucket}, ${bucket}, ${rule.private ? 'false' : 'true'}, ${rule.maxBytes}, ${types})
ON CONFLICT (id) DO UPDATE SET
  public = EXCLUDED.public,
  file_size_limit = EXCLUDED.file_size_limit,
  allowed_mime_types = EXCLUDED.allowed_mime_types;

${policies
  .map((p) => `SELECT public.dndev_claim_policy('storage.objects'::regclass, ${sqlText(p.name)}, '${p.command}', ${sqlText(shape(p))}::jsonb);`)
  .join('\n')}
${policies.map((p) => `DROP POLICY IF EXISTS "${p.name}" ON storage.objects;`).join('\n')}
${policies
  .map(
    (p) =>
      `CREATE POLICY "${p.name}" ON storage.objects\n  FOR ${p.command}` +
      (p.using !== undefined ? ` USING (${p.using})` : '') +
      (p.check !== undefined ? `${p.using !== undefined ? '\n ' : ''} WITH CHECK (${p.check})` : '') +
      `;\nCOMMENT ON POLICY "${p.name}" ON storage.objects IS '${POLICY_MARKER}';`
  )
  .join('\n')}`);
  }
  const ownedList = `ARRAY[${owned.map(sqlText).join(', ')}]::name[]`;
  const bucketList = `ARRAY[${buckets.map((b) => sqlText(b.bucket)).join(', ')}]::text[]`;
  parts.push(`
-- Generated storage policies of buckets no upload field names any more: dropped.
-- Hand-written policies naming a generated bucket stay (they add to the generated ones): warned.
DO $$
DECLARE
  p record;
  b text;
BEGIN
  FOR p IN
    SELECT pol.polname,
           coalesce(pg_catalog.obj_description(pol.oid, 'pg_policy'), '') AS note,
           coalesce(pg_catalog.pg_get_expr(pol.polqual, pol.polrelid), '') || ' ' ||
             coalesce(pg_catalog.pg_get_expr(pol.polwithcheck, pol.polrelid), '') AS expr
      FROM pg_catalog.pg_policy pol
     WHERE pol.polrelid = 'storage.objects'::regclass
  LOOP
    IF p.note LIKE '${FRAMEWORK_MARKER}%' THEN
      IF NOT p.polname = ANY (${ownedList}) THEN
        EXECUTE format('DROP POLICY %I ON storage.objects', p.polname);
      END IF;
    ELSE
      FOREACH b IN ARRAY ${bucketList} LOOP
        IF position(quote_literal(b) IN p.expr) > 0 THEN
          RAISE WARNING 'dndev: storage.objects policy % (written by hand) also grants access to bucket %: the generated policies %_upload_* set who writes it; drop the hand-written one if it is not meant to add to them (DROP POLICY % ON storage.objects;)',
            quote_ident(p.polname), b, b, quote_ident(p.polname);
        END IF;
      END LOOP;
    END IF;
  END LOOP;
END
$$;
`);
  return parts.join('\n');
}
