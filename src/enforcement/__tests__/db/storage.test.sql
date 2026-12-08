-- packages/providers/supabase/src/enforcement/__tests__/db/storage.test.sql
--
-- The generated storage rules (`dn generate sql`) of the storage test entities (storageEntities.ts):
--   gallery  StorageGallery.photos (images, entity create/update user), .cover (image, editable
--            admin, box 4000x3000): one rule, image/webp, 14,400,000 bytes, writers user and above
--   reports  StorageReport.report (private document, accept application/pdf, maxSize 5,000,000,
--            visibility admin), .summary (private documents, any type, visibility user): one
--            private rule (public false), any type, 26,214,400 bytes, writers admin, readers user
-- Writers insert, read, update and delete objects of their bucket; readers of a private bucket
-- read (they sign the URLs); other roles and anon nothing.
-- Disposable runner only (run.sh); everything is rolled back.
--   psql -U postgres -v ON_ERROR_STOP=1 -q -tA -f storage.test.sql

\set ON_ERROR_STOP 1
BEGIN;
SET client_min_messages = warning;

CREATE OR REPLACE FUNCTION pg_temp.expect_eq(actual anyelement, expected anyelement, what text) RETURNS void LANGUAGE plpgsql AS $$
BEGIN
  IF actual IS DISTINCT FROM expected THEN
    RAISE EXCEPTION '% : expected %, got %', what, expected, actual;
  END IF;
END $$;

CREATE OR REPLACE FUNCTION pg_temp.expect_denied(stmt text) RETURNS void LANGUAGE plpgsql AS $$
BEGIN
  BEGIN
    EXECUTE stmt;
  EXCEPTION WHEN insufficient_privilege THEN
    RETURN;
  END;
  RAISE EXCEPTION 'expected an RLS denial but statement succeeded: %', stmt;
END $$;

CREATE OR REPLACE FUNCTION pg_temp.claims(r text, uid text) RETURNS void LANGUAGE sql AS $$
  SELECT set_config('request.jwt.claims',
           CASE WHEN uid = '' THEN '{"role":"anon"}'
                ELSE jsonb_build_object('sub', uid, 'role', 'authenticated',
                       'app_metadata', jsonb_strip_nulls(jsonb_build_object('role', r)))::text END, true),
         set_config('request.jwt.claim.sub', uid, true)
$$;

-- Buckets: public, the combined limit and types
SELECT pg_temp.expect_eq(
  (SELECT row(public, file_size_limit, allowed_mime_types)::text FROM storage.buckets WHERE id = 'gallery'),
  row(true, 14400000::bigint, ARRAY['image/webp'])::text, 'gallery bucket');
SELECT pg_temp.expect_eq(
  (SELECT row(public, file_size_limit, allowed_mime_types)::text FROM storage.buckets WHERE id = 'reports'),
  row(false, 26214400::bigint, NULL::text[])::text, 'reports bucket (private)');

-- gallery: a signed-in user writes, reads back, updates and deletes; anon nothing
SELECT pg_temp.claims(NULL, '00000000-0000-0000-0000-000000000001');
SET LOCAL ROLE authenticated;
INSERT INTO storage.objects (bucket_id, name) VALUES ('gallery', 'a_full.webp');
SELECT pg_temp.expect_eq((SELECT count(*) FROM storage.objects WHERE bucket_id = 'gallery'), 1::bigint, 'user reads gallery objects');
UPDATE storage.objects SET name = 'b_full.webp' WHERE bucket_id = 'gallery';
SELECT pg_temp.expect_eq((SELECT name FROM storage.objects WHERE bucket_id = 'gallery'), 'b_full.webp', 'user updates gallery objects');
-- ...but not the admin-written private bucket
SELECT pg_temp.expect_denied($$INSERT INTO storage.objects (bucket_id, name) VALUES ('reports', 'r.pdf')$$);
-- ...nor a bucket no field names
SELECT pg_temp.expect_denied($$INSERT INTO storage.objects (bucket_id, name) VALUES ('other', 'x')$$);
RESET ROLE;

SELECT pg_temp.claims(NULL, '');
SET LOCAL ROLE anon;
SELECT pg_temp.expect_denied($$INSERT INTO storage.objects (bucket_id, name) VALUES ('gallery', 'anon.webp')$$);
SELECT pg_temp.expect_eq((SELECT count(*) FROM storage.objects), 0::bigint, 'anon lists no objects');
DELETE FROM storage.objects WHERE bucket_id = 'gallery';
RESET ROLE;
SELECT pg_temp.expect_eq((SELECT count(*) FROM storage.objects WHERE bucket_id = 'gallery'), 1::bigint, 'anon deletes nothing');

-- reports (private): admins write; signed-in users read (sign) but neither write nor delete; anon nothing
SELECT pg_temp.claims('admin', '00000000-0000-0000-0000-000000000002');
SET LOCAL ROLE authenticated;
INSERT INTO storage.objects (bucket_id, name) VALUES ('reports', 'r.pdf');
RESET ROLE;
SELECT pg_temp.claims(NULL, '00000000-0000-0000-0000-000000000001');
SET LOCAL ROLE authenticated;
SELECT pg_temp.expect_eq((SELECT count(*) FROM storage.objects WHERE bucket_id = 'reports'), 1::bigint, 'user reads reports objects');
SELECT pg_temp.expect_denied($$INSERT INTO storage.objects (bucket_id, name) VALUES ('reports', 'u.pdf')$$);
DELETE FROM storage.objects WHERE bucket_id = 'reports';
RESET ROLE;
SELECT pg_temp.expect_eq((SELECT count(*) FROM storage.objects WHERE bucket_id = 'reports'), 1::bigint, 'user deletes no reports objects');
SELECT pg_temp.claims(NULL, '');
SET LOCAL ROLE anon;
SELECT pg_temp.expect_eq((SELECT count(*) FROM storage.objects WHERE bucket_id = 'reports'), 0::bigint, 'anon reads no reports objects');
RESET ROLE;
SELECT pg_temp.claims('admin', '00000000-0000-0000-0000-000000000002');
SET LOCAL ROLE authenticated;
DELETE FROM storage.objects WHERE bucket_id = 'reports';
SELECT pg_temp.expect_eq((SELECT count(*) FROM storage.objects WHERE bucket_id = 'reports'), 0::bigint, 'admin deletes reports objects');
DELETE FROM storage.objects WHERE bucket_id = 'gallery';
SELECT pg_temp.expect_eq((SELECT count(*) FROM storage.objects WHERE bucket_id = 'gallery'), 0::bigint, 'admin deletes gallery objects');
RESET ROLE;

ROLLBACK;
SELECT 'STORAGE RULES TESTS PASSED';
