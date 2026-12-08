-- packages/providers/supabase/src/enforcement/__tests__/db/access.test.sql
--
-- The generated access SQL (`dn generate sql`) of the access test entities
-- (core/schemas/src/common/__tests__/fixtures/testEntities.ts):
--   rule_tips          read guest, rowAuth { required: ruleRequired, role: ruleRole, tier: ruleTier }
--   owned_notes        create guest, read admin, ownership { ownerFields: [createdById] }
--   guest_submissions  create guest, read admin, rateLimit.create { max 3, windowSeconds 60 }
--   unique_codes       uniqueKeys code; (groupId, rank); slug skipForDrafts
--   member_notes       create user, read admin (inserted without read-back)
-- Each visitor reads only the rows whose page-access rule they pass (can.navigate: signed in,
-- role and above, tier and above; admins read all); malformed subscription claims pass no tier
-- rule; a row without a rule is read by admins only; anon inserts only where access.create is guest, only the
-- writable columns, without reading the row back; creates over the limit fail with PT429, per
-- login else per client IP; server roles are not limited; unique keys refuse duplicates
-- (case-insensitive, empty values unchecked, drafts out with skipForDrafts). Disposable runner only (run.sh);
-- everything is rolled back. Values are fixtures.
--   psql -U postgres -v ON_ERROR_STOP=1 -q -tA -f access.test.sql

\set ON_ERROR_STOP 1
BEGIN;
SET client_min_messages = warning;

CREATE OR REPLACE FUNCTION pg_temp.expect_error(stmt text, pattern text, state text DEFAULT NULL) RETURNS void LANGUAGE plpgsql AS $$
BEGIN
  BEGIN
    EXECUTE stmt;
  EXCEPTION WHEN OTHERS THEN
    IF SQLERRM !~ pattern THEN
      RAISE EXCEPTION 'expected error ~ "%" for [%], got "%"', pattern, stmt, SQLERRM;
    END IF;
    IF state IS NOT NULL AND SQLSTATE <> state THEN
      RAISE EXCEPTION 'expected SQLSTATE % for [%], got %', state, stmt, SQLSTATE;
    END IF;
    RETURN;
  END;
  RAISE EXCEPTION 'expected error ~ "%" but statement succeeded: %', pattern, stmt;
END $$;

CREATE OR REPLACE FUNCTION pg_temp.expect_eq(actual anyelement, expected anyelement, what text) RETURNS void LANGUAGE plpgsql AS $$
BEGIN
  IF actual IS DISTINCT FROM expected THEN
    RAISE EXCEPTION '% : expected %, got %', what, expected, actual;
  END IF;
END $$;

-- Claims of a caller: uid '' = a visitor not signed in; role NULL = no role claim;
-- sub = the app_metadata.subscription value (absent when NULL).
CREATE OR REPLACE FUNCTION pg_temp.claims(r text, uid text, sub jsonb DEFAULT NULL) RETURNS void LANGUAGE sql AS $$
  SELECT set_config('request.jwt.claims',
           CASE WHEN uid = '' THEN '{"role":"anon"}'
                ELSE jsonb_build_object('sub', uid, 'role', 'authenticated',
                       'app_metadata', jsonb_strip_nulls(jsonb_build_object('role', r))
                                       || CASE WHEN sub IS NULL THEN '{}'::jsonb ELSE jsonb_build_object('subscription', sub) END)::text END, true),
         set_config('request.jwt.claim.sub', uid, true)
$$;

-- A well-formed subscription claim of `tier`.
CREATE OR REPLACE FUNCTION pg_temp.sub(tier text) RETURNS jsonb LANGUAGE sql AS $$
  SELECT jsonb_build_object('tier', tier, 'status', 'active', 'subscriptionEnd', NULL, 'updatedAt', '2026-11-30T10:00:00.000Z')
$$;

-- Rows of rule_tips the current caller reads.
CREATE OR REPLACE FUNCTION pg_temp.tips() RETURNS text LANGUAGE sql AS $$
  SELECT coalesce(string_agg(body, ',' ORDER BY body), '') FROM public.rule_tips
$$;

GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA pg_temp TO anon, authenticated;

INSERT INTO public.rule_tips (body, rule_required, rule_role, rule_tier, status) VALUES
  ('public', false, NULL, NULL, 'available'),
  ('public-draft', false, NULL, NULL, 'draft'),
  ('signed-in', true, NULL, NULL, 'available'),
  ('pro', false, NULL, 'pro', 'available'),
  ('signed-in-pro', true, NULL, 'pro', 'available'),
  ('guest-role', false, 'guest', NULL, 'available'),
  ('user-role', false, 'user', NULL, 'available'),
  ('admin-role', false, 'admin', NULL, 'available'),
  ('unknown-tier', false, NULL, 'gold', 'available');
-- A row written before the rule columns existed (its required rule is NULL; rolled back)
ALTER TABLE public.rule_tips DROP CONSTRAINT rule_tips_rule_required_required;
INSERT INTO public.rule_tips (body, status) VALUES ('no-rule', 'available');

-- 1. Row access rule: can.navigate on each row's rule, role and tier from the session claims.
SET LOCAL ROLE anon;
SELECT pg_temp.claims(NULL, '');
SELECT pg_temp.expect_eq(pg_temp.tips(), 'public', 'guest: no rule only (a role rule needs a session), drafts hidden');
-- anon reads no rule column (column privileges), the policy still reads them
SELECT pg_temp.expect_error('SELECT rule_role FROM public.rule_tips', 'permission denied');
RESET ROLE;

SET LOCAL ROLE authenticated;
SELECT pg_temp.claims(NULL, '11111111-1111-1111-1111-111111111111');
SELECT pg_temp.expect_eq(pg_temp.tips(), 'guest-role,public,signed-in,user-role', 'signed in, no role, no subscription: user / free');
SELECT pg_temp.claims('', '11111111-1111-1111-1111-111111111111');
SELECT pg_temp.expect_eq(pg_temp.tips(), 'guest-role,public,signed-in,user-role', 'empty role claim: user');
SELECT pg_temp.claims(NULL, '11111111-1111-1111-1111-111111111111', 'null'::jsonb);
SELECT pg_temp.expect_eq(pg_temp.tips(), 'guest-role,public,signed-in,user-role', 'subscription null: free');
SELECT pg_temp.claims(NULL, '11111111-1111-1111-1111-111111111111', pg_temp.sub('pro'));
SELECT pg_temp.expect_eq(pg_temp.tips(), 'guest-role,pro,public,signed-in,signed-in-pro,user-role', 'subscription pro: pro rows too');
SELECT pg_temp.claims(NULL, '11111111-1111-1111-1111-111111111111', pg_temp.sub('ai'));
SELECT pg_temp.expect_eq(pg_temp.tips(), 'guest-role,pro,public,signed-in,signed-in-pro,user-role', 'tier above pro: pro rows too');
SELECT pg_temp.claims(NULL, '11111111-1111-1111-1111-111111111111',
  pg_temp.sub('pro') || '{"status":"canceled","subscriptionEnd":"2020-01-01T00:00:00Z","features":["a"],"isDefault":false}');
SELECT pg_temp.expect_eq(pg_temp.tips(), 'guest-role,pro,public,signed-in,signed-in-pro,user-role', 'declared tier, status and expiry not checked (framework tier rule)');
SELECT pg_temp.claims('coach', '11111111-1111-1111-1111-111111111111');
SELECT pg_temp.expect_eq(pg_temp.tips(), 'public,signed-in', 'unknown app role: passes no role rule');
-- malformed present claims: no tier, so no tier rule passes
SELECT pg_temp.claims(NULL, '11111111-1111-1111-1111-111111111111', pg_temp.sub('pro') - 'updatedAt');
SELECT pg_temp.expect_eq(pg_temp.tips(), 'guest-role,public,signed-in,user-role', 'subscription without updatedAt: no tier');
SELECT pg_temp.claims(NULL, '11111111-1111-1111-1111-111111111111', pg_temp.sub('pro') || '{"updatedAt":"yesterday"}');
SELECT pg_temp.expect_eq(pg_temp.tips(), 'guest-role,public,signed-in,user-role', 'updatedAt not an ISO timestamp: no tier');
SELECT pg_temp.claims(NULL, '11111111-1111-1111-1111-111111111111', pg_temp.sub('pro') || '{"features":[1]}');
SELECT pg_temp.expect_eq(pg_temp.tips(), 'guest-role,public,signed-in,user-role', 'features not strings: no tier');
SELECT pg_temp.claims(NULL, '11111111-1111-1111-1111-111111111111', '"pro"'::jsonb);
SELECT pg_temp.expect_eq(pg_temp.tips(), 'guest-role,public,signed-in,user-role', 'subscription not an object: no tier');
SELECT pg_temp.claims(NULL, '11111111-1111-1111-1111-111111111111', pg_temp.sub('pro') || '{"subscriptionEnd":"2027-01-01 10:00:00+02"}');
SELECT pg_temp.expect_eq(pg_temp.tips(), 'guest-role,pro,public,signed-in,signed-in-pro,user-role', 'space-separated ISO timestamp with offset: valid');
-- admins read every row (to manage them), drafts and rows without a rule included
SELECT pg_temp.claims('admin', '22222222-2222-2222-2222-222222222222');
SELECT pg_temp.expect_eq(pg_temp.tips(), 'admin-role,guest-role,no-rule,pro,public,public-draft,signed-in,signed-in-pro,unknown-tier,user-role', 'admin: every row');
RESET ROLE;

-- 2. Guest inserts: guest-create entity only, writable columns only, no read back.
SET LOCAL ROLE anon;
SELECT pg_temp.claims(NULL, '');
SELECT set_config('request.headers', '{"x-forwarded-for":"9.9.9.9, 203.0.113.7"}', true);
INSERT INTO public.guest_submissions (id, email, message, status)
  VALUES ('aaaaaaaa-0000-0000-0000-000000000001', 'a@example.com', 'hello', 'available');
SELECT pg_temp.expect_error(
  $q$INSERT INTO public.guest_submissions (email, created_by_id) VALUES ('b@example.com', '11111111-1111-1111-1111-111111111111')$q$,
  'permission denied', '42501');
SELECT pg_temp.expect_error(
  $q$INSERT INTO public.guest_submissions (email, reference) VALUES ('b@example.com', 'R-1')$q$,
  'permission denied', '42501');
-- reading the row back (RETURNING) needs the select policy: refused for a row only admins read
SELECT pg_temp.expect_error(
  $q$INSERT INTO public.guest_submissions (email) VALUES ('c@example.com') RETURNING id$q$,
  'row-level security', '42501');
SELECT pg_temp.expect_error(
  $q$INSERT INTO public.rule_tips (body, rule_required) VALUES ('x', false)$q$,
  'permission denied', '42501');
RESET ROLE;
SELECT pg_temp.expect_eq(
  (SELECT count(*)::int FROM public.guest_submissions WHERE email = 'a@example.com' AND created_by_id IS NULL), 1,
  'guest row written, created_by_id NULL');

-- 3. Create rate limit: max 3 per caller per window; 1 already counted for this IP.
SET LOCAL ROLE anon;
INSERT INTO public.guest_submissions (email) VALUES ('a2@example.com');
INSERT INTO public.guest_submissions (email) VALUES ('a3@example.com');
SELECT pg_temp.expect_error(
  $q$INSERT INTO public.guest_submissions (email) VALUES ('a4@example.com')$q$,
  '^guest_submissions_create_rate_limited: at most 3 creates per 60 seconds$', 'PT429');
-- several rows in one statement count one each, and fail together
SELECT set_config('request.headers', '{"cf-connecting-ip":"198.51.100.1"}', true);
SELECT pg_temp.expect_error(
  $q$INSERT INTO public.guest_submissions (email) VALUES ('m1@example.com'), ('m2@example.com'), ('m3@example.com'), ('m4@example.com')$q$,
  'create_rate_limited', 'PT429');
INSERT INTO public.guest_submissions (email) VALUES ('c1@example.com'), ('c2@example.com'), ('c3@example.com');
-- no usable header: one shared 'unknown' bucket
SELECT set_config('request.headers', '{"x-forwarded-for":"not-an-ip"}', true);
INSERT INTO public.guest_submissions (email) VALUES ('u1@example.com');
RESET ROLE;
SELECT pg_temp.expect_eq(
  (SELECT string_agg(key || '=' || attempts, ',' ORDER BY key) FROM public.rate_limits WHERE key LIKE 'guest_submissions:create:%'),
  'guest_submissions:create:ip:198.51.100.1=3,guest_submissions:create:ip:203.0.113.7=3,guest_submissions:create:ip:unknown=1',
  'keys: table, create, rightmost x-forwarded-for / cf-connecting-ip / unknown; refused creates not counted');

-- signed-in callers: per login, whatever the IP
SET LOCAL ROLE authenticated;
SELECT pg_temp.claims(NULL, '33333333-3333-3333-3333-333333333333');
INSERT INTO public.guest_submissions (email) VALUES ('s1@example.com'), ('s2@example.com'), ('s3@example.com');
SELECT pg_temp.expect_error(
  $q$INSERT INTO public.guest_submissions (email) VALUES ('s4@example.com')$q$, 'create_rate_limited', 'PT429');
RESET ROLE;
SELECT pg_temp.expect_eq(
  (SELECT attempts FROM public.rate_limits WHERE key = 'guest_submissions:create:uid:33333333-3333-3333-3333-333333333333'), 3,
  'signed-in key: uid');

-- server roles (migrations, scripts, service_role) are not limited
INSERT INTO public.guest_submissions (email) SELECT 'bulk' || g || '@example.com' FROM generate_series(1, 10) AS g;
SET LOCAL ROLE service_role;
INSERT INTO public.guest_submissions (email) SELECT 'svc' || g || '@example.com' FROM generate_series(1, 10) AS g;
RESET ROLE;
SELECT pg_temp.expect_eq(
  (SELECT count(*)::int FROM public.guest_submissions WHERE email LIKE 'bulk%' OR email LIKE 'svc%'), 20,
  'server inserts not limited');

-- 4. Unique keys (unique_codes: code; (group_id, rank); slug with skipForDrafts), any role.
SELECT pg_temp.expect_eq(
  obj_description('public.unique_codes_code_unique'::regclass, 'pg_class'),
  'dndev:unique:(lower(code)) WHERE code <> '''' AND status <> ''deleted''', 'index carries its definition');
INSERT INTO public.unique_codes (code) VALUES ('ABC');
SELECT pg_temp.expect_error($q$INSERT INTO public.unique_codes (code) VALUES ('abc')$q$, 'unique_codes_code_unique', '23505');
-- empty and null values are not checked
INSERT INTO public.unique_codes (code) VALUES (''), (''), (NULL), (NULL);
-- a soft-deleted row is gone: its key is free again (and several deleted rows may share it)
INSERT INTO public.unique_codes (code, status) VALUES ('gone', 'deleted'), ('Gone', 'deleted');
INSERT INTO public.unique_codes (code) VALUES ('GONE');
-- every other status counts (a draft too, without skipForDrafts)
INSERT INTO public.unique_codes (code, status) VALUES ('kept', 'draft');
SELECT pg_temp.expect_error($q$INSERT INTO public.unique_codes (code) VALUES ('KEPT')$q$, 'duplicate key', '23505');
-- deleting a row frees its key; restoring it while the key is taken is refused
UPDATE public.unique_codes SET status = 'deleted' WHERE code = 'GONE';
INSERT INTO public.unique_codes (code) VALUES ('gone!'), ('gOnE');
SELECT pg_temp.expect_error(
  $q$UPDATE public.unique_codes SET status = 'available' WHERE code = 'GONE'$q$, 'unique_codes_code_unique', '23505');
-- composite key
INSERT INTO public.unique_codes (group_id, rank) VALUES ('aaaaaaaa-0000-0000-0000-00000000000a', 1), ('aaaaaaaa-0000-0000-0000-00000000000a', 2);
SELECT pg_temp.expect_error(
  $q$INSERT INTO public.unique_codes (group_id, rank) VALUES ('aaaaaaaa-0000-0000-0000-00000000000a', 1)$q$,
  'unique_codes_group_id_rank_unique', '23505');
-- skipForDrafts: drafts never conflict; two published rows do
INSERT INTO public.unique_codes (slug, status) VALUES ('serum', 'draft'), ('serum', 'draft'), ('serum', 'available');
SELECT pg_temp.expect_error(
  $q$INSERT INTO public.unique_codes (slug, status) VALUES ('Serum', 'available')$q$, 'unique_codes_slug_unique', '23505');
-- a guest insert through PostgREST hits the same index
SET LOCAL ROLE anon;
SELECT pg_temp.claims(NULL, '');
SELECT pg_temp.expect_error($q$INSERT INTO public.unique_codes (id, code) VALUES (gen_random_uuid(), 'Abc')$q$, 'duplicate key', '23505');
RESET ROLE;

-- 5. Signed-in non-admin creates a row only admins read (member_notes: create user, read admin):
-- the insert passes without reading the row back (what the adapter sends), fails with a read-back.
SET LOCAL ROLE authenticated;
SELECT pg_temp.claims(NULL, '44444444-4444-4444-4444-444444444444');
INSERT INTO public.member_notes (id, body, created_by_id, updated_by_id)
  VALUES ('bbbbbbbb-0000-0000-0000-000000000001', 'note', '44444444-4444-4444-4444-444444444444', '44444444-4444-4444-4444-444444444444');
SELECT pg_temp.expect_error(
  $q$INSERT INTO public.member_notes (body) VALUES ('again') RETURNING id$q$, 'row-level security', '42501');
SELECT pg_temp.expect_eq((SELECT count(*)::int FROM public.member_notes), 0, 'the user still reads none');
SELECT pg_temp.claims(NULL, '');
SET LOCAL ROLE anon;
SELECT pg_temp.expect_error($q$INSERT INTO public.member_notes (body) VALUES ('anon')$q$, 'permission denied', '42501');
RESET ROLE;
SELECT pg_temp.expect_eq(
  (SELECT created_by_id::text FROM public.member_notes WHERE id = 'bbbbbbbb-0000-0000-0000-000000000001'),
  '44444444-4444-4444-4444-444444444444', 'written, stamped with the user');

-- 6. Owner read (owned_notes: create guest, read admin, ownership createdById): a signed-in
-- user reads the rows they created, not another user's nor a guest's; admins read every row.
SET LOCAL ROLE authenticated;
SELECT pg_temp.claims(NULL, '55555555-5555-5555-5555-555555555555');
INSERT INTO public.owned_notes (body) VALUES ('mine');
SELECT pg_temp.claims(NULL, '66666666-6666-6666-6666-666666666666');
INSERT INTO public.owned_notes (body) VALUES ('theirs');
SELECT pg_temp.claims(NULL, '');
SET LOCAL ROLE anon;
INSERT INTO public.owned_notes (body) VALUES ('guest');
SELECT pg_temp.expect_eq((SELECT count(*)::int FROM public.owned_notes), 0, 'a guest reads none (no owner)');
SET LOCAL ROLE authenticated;
SELECT pg_temp.claims(NULL, '55555555-5555-5555-5555-555555555555');
SELECT pg_temp.expect_eq((SELECT string_agg(body, ',') FROM public.owned_notes), 'mine', 'the creator reads their own row only');
SELECT pg_temp.claims('admin', '22222222-2222-2222-2222-222222222222');
SELECT pg_temp.expect_eq((SELECT string_agg(body, ',' ORDER BY body) FROM public.owned_notes), 'guest,mine,theirs', 'admin: every row');
RESET ROLE;

-- 7. Editable guard, values the caller did not write (contract_notes: admin_note editable admin,
-- tech_note technical, program locked; update: owners). A DEFAULT an app migration set on a
-- restricted column, a default drawn from a sequence, an identity column: a user's insert that
-- does not send them passes, one that sends another value is refused. A generated column
-- (NEW does not hold its value in a BEFORE trigger): a user's update of another column passes.
ALTER TABLE public.contract_notes ALTER COLUMN admin_note SET DEFAULT 'pending';
CREATE SEQUENCE public.contract_notes_tech_seq;
GRANT USAGE ON SEQUENCE public.contract_notes_tech_seq TO authenticated;
ALTER TABLE public.contract_notes ALTER COLUMN tech_note SET DEFAULT 'T' || nextval('public.contract_notes_tech_seq');
ALTER TABLE public.contract_notes ALTER COLUMN program SET DATA TYPE integer USING NULL, ALTER COLUMN program SET NOT NULL,
  ALTER COLUMN program ADD GENERATED BY DEFAULT AS IDENTITY;
SET LOCAL ROLE authenticated;
SELECT pg_temp.claims(NULL, '77777777-7777-7777-7777-777777777777');
INSERT INTO public.contract_notes (id, body) VALUES ('e0000000-0000-0000-0000-000000000001', 'defaults');
SELECT pg_temp.expect_error(
  $q$INSERT INTO public.contract_notes (id, body, admin_note) VALUES (gen_random_uuid(), 'x', 'mine')$q$,
  'contract_notes_admin_note_not_editable', 'DN403');
SELECT pg_temp.expect_error(
  $q$INSERT INTO public.contract_notes (id, body, tech_note) VALUES (gen_random_uuid(), 'x', 'T999')$q$,
  'contract_notes_tech_note_not_editable', 'DN403');
SELECT pg_temp.expect_error(
  $q$INSERT INTO public.contract_notes (id, body, program) VALUES (gen_random_uuid(), 'x', 999)$q$,
  'contract_notes_program_not_editable', 'DN403');
RESET ROLE;
SELECT pg_temp.expect_eq(
  (SELECT admin_note || ',' || tech_note || ',' || (program IS NOT NULL) FROM public.contract_notes WHERE id = 'e0000000-0000-0000-0000-000000000001'),
  'pending,T1,true', 'the defaults were written');
ALTER TABLE public.contract_notes DROP COLUMN program;
ALTER TABLE public.contract_notes ADD COLUMN program text GENERATED ALWAYS AS (upper(body)) STORED;
SET LOCAL ROLE authenticated;
SELECT pg_temp.claims(NULL, '77777777-7777-7777-7777-777777777777');
UPDATE public.contract_notes SET body = 'changed' WHERE id = 'e0000000-0000-0000-0000-000000000001';
RESET ROLE;
SELECT pg_temp.expect_eq(
  (SELECT program FROM public.contract_notes WHERE id = 'e0000000-0000-0000-0000-000000000001'), 'CHANGED',
  'a user updates a row with a generated restricted column');

-- 8. Status values (owned_tasks declares its status rule): an unknown status is refused for
-- every role, server roles included (the CHECK); the entity's own status passes.
SELECT pg_temp.expect_error(
  $q$INSERT INTO public.owned_tasks (body, status) VALUES ('x', 'approved-by-nobody')$q$, 'owned_tasks_status_options', '23514');
INSERT INTO public.owned_tasks (body, status) VALUES ('x', 'approved');

SELECT 'ALL ACCESS SQL TESTS PASSED';
ROLLBACK;
