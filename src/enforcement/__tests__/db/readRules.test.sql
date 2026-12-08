-- packages/providers/supabase/src/enforcement/__tests__/db/readRules.test.sql
--
-- The generated read rules (`dn generate sql`) of the read test entities
-- (core/schemas/src/common/__tests__/fixtures/testEntities.ts):
--   read_brands          read guest, update user (owner createdById), status editable by the owner
--   read_products        read guest, readWhen brandStatus == 'available', brandStatus = mirror of brandId.status
--   read_pairings        read guest, two mirrors (brand status, product status), both pinned to 'available'
--   read_campaign_items  read user, rowAuth { required, tier } and readWhen campaignStatus == 'available'
--   read_orders / read_order_lines  read admin; the line's owner field orderUserId mirrors the order's userId
-- A mirror is filled by the database, refused from a caller below admin (DN403), overwritten
-- for an admin; a parent change reaches the children even when its writer may not touch them;
-- a deleted parent empties the mirror; several mirrors on one row; an owner through a mirror;
-- rowAuth and readWhen in one policy; framework indexes on the rule columns.
-- Disposable runner only (run.sh); everything is rolled back. Values are fixtures.
--   psql -U postgres -v ON_ERROR_STOP=1 -q -tA -f readRules.test.sql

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

CREATE OR REPLACE FUNCTION pg_temp.claims(r text, uid text, sub jsonb DEFAULT NULL) RETURNS void LANGUAGE sql AS $$
  SELECT set_config('request.jwt.claims',
           CASE WHEN uid = '' THEN '{"role":"anon"}'
                ELSE jsonb_build_object('sub', uid, 'role', 'authenticated',
                       'app_metadata', jsonb_strip_nulls(jsonb_build_object('role', r))
                                       || CASE WHEN sub IS NULL THEN '{}'::jsonb ELSE jsonb_build_object('subscription', sub) END)::text END, true),
         set_config('request.jwt.claim.sub', uid, true)
$$;

-- Names of the rows of `tbl` the current caller reads (column `col`), comma-separated
CREATE OR REPLACE FUNCTION pg_temp.seen(tbl text, col text) RETURNS text LANGUAGE plpgsql AS $$
DECLARE result text;
BEGIN
  EXECUTE format('SELECT coalesce(string_agg(%I::text, '','' ORDER BY %I::text), '''') FROM public.%I', col, col, tbl) INTO result;
  RETURN result;
END $$;

GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA pg_temp TO anon, authenticated;

-- Brand 1 owned by user U (11…), brand 2 by nobody below admin
INSERT INTO public.read_brands (id, name, status, created_by_id) VALUES
  ('b2000000-0000-0000-0000-000000000001', 'brand-one', 'available', '11111111-1111-1111-1111-111111111111'),
  ('b2000000-0000-0000-0000-000000000002', 'brand-two', 'available', NULL);

-- 1. Insert without the mirror: the database fills it from the brand
INSERT INTO public.read_products (id, name, brand_id) VALUES ('c2000000-0000-0000-0000-000000000001', 'p1', 'b2000000-0000-0000-0000-000000000001');
SELECT pg_temp.expect_eq((SELECT brand_status FROM public.read_products WHERE name = 'p1'), 'available', 'mirror filled on insert');

-- 2. A user sending a mirror value: refused by the editable guard (it fires before the pull)
SET LOCAL ROLE authenticated;
SELECT pg_temp.claims(NULL, '11111111-1111-1111-1111-111111111111');
SELECT pg_temp.expect_error($q$INSERT INTO public.read_products (name, brand_id, brand_status) VALUES ('spoof', 'b2000000-0000-0000-0000-000000000001', 'available')$q$, 'read_products_brand_status_not_editable', 'DN403');
-- The same user creates a product without it: allowed, the mirror filled
INSERT INTO public.read_products (id, name, brand_id) VALUES ('c2000000-0000-0000-0000-000000000002', 'p2', 'b2000000-0000-0000-0000-000000000002');
RESET ROLE;
SELECT pg_temp.expect_eq((SELECT brand_status FROM public.read_products WHERE name = 'p2'), 'available', 'mirror filled for a user insert');

-- 3. An admin sending a mirror value: overwritten with the brand's
SET LOCAL ROLE authenticated;
SELECT pg_temp.claims('admin', '22222222-2222-2222-2222-222222222222');
INSERT INTO public.read_products (id, name, brand_id, brand_status) VALUES ('c2000000-0000-0000-0000-000000000003', 'p3', 'b2000000-0000-0000-0000-000000000002', 'spoofed');
RESET ROLE;
SELECT pg_temp.expect_eq((SELECT brand_status FROM public.read_products WHERE name = 'p3'), 'available', 'admin mirror value overwritten');

-- 4. The brand's owner (a user without any update right on products) hides the brand: its products follow
SET LOCAL ROLE authenticated;
SELECT pg_temp.claims(NULL, '11111111-1111-1111-1111-111111111111');
WITH changed AS (UPDATE public.read_products SET name = 'x' WHERE name = 'p1' RETURNING id)
  SELECT pg_temp.expect_eq(count(*)::int, 0, 'the brand owner may not update products') FROM changed;
UPDATE public.read_brands SET status = 'draft' WHERE id = 'b2000000-0000-0000-0000-000000000001';
RESET ROLE;
SELECT pg_temp.expect_eq((SELECT brand_status FROM public.read_products WHERE name = 'p1'), 'draft', 'brand change reaches its products');
SELECT pg_temp.expect_eq((SELECT status FROM public.read_products WHERE name = 'p1'), 'available', 'the product status is untouched');
SET LOCAL ROLE anon;
SELECT pg_temp.claims(NULL, '');
SELECT pg_temp.expect_eq(pg_temp.seen('read_products', 'name'), 'p2,p3', 'a guest reads the products of available brands only');
RESET ROLE;
SET LOCAL ROLE authenticated;
SELECT pg_temp.claims('admin', '22222222-2222-2222-2222-222222222222');
SELECT pg_temp.expect_eq(pg_temp.seen('read_products', 'name'), 'p1,p2,p3', 'an admin reads every product');
RESET ROLE;
-- A product moved to another brand takes that brand's value
UPDATE public.read_products SET brand_id = 'b2000000-0000-0000-0000-000000000002' WHERE name = 'p1';
SELECT pg_temp.expect_eq((SELECT brand_status FROM public.read_products WHERE name = 'p1'), 'available', 'a new reference pulls the new value');

-- 5. A deleted brand empties the mirror: its products are hidden
DELETE FROM public.read_brands WHERE id = 'b2000000-0000-0000-0000-000000000002';
SELECT pg_temp.expect_eq((SELECT count(*)::int FROM public.read_products WHERE brand_status IS NULL), 3, 'a deleted brand empties the mirrors');
SET LOCAL ROLE anon;
SELECT pg_temp.claims(NULL, '');
SELECT pg_temp.expect_eq(pg_temp.seen('read_products', 'name'), '', 'products of a deleted brand are hidden');
RESET ROLE;

-- 6. Two mirrors on one row: both parents must be available
INSERT INTO public.read_brands (id, name, status) VALUES ('b2000000-0000-0000-0000-000000000003', 'brand-three', 'available');
INSERT INTO public.read_products (id, name, brand_id) VALUES ('c2000000-0000-0000-0000-000000000004', 'p4', 'b2000000-0000-0000-0000-000000000003');
INSERT INTO public.read_pairings (id, brand_id, product_id) VALUES ('d2000000-0000-0000-0000-000000000001', 'b2000000-0000-0000-0000-000000000003', 'c2000000-0000-0000-0000-000000000004');
SELECT pg_temp.expect_eq((SELECT brand_status || '/' || product_status FROM public.read_pairings), 'available/available', 'both mirrors filled');
SET LOCAL ROLE anon;
SELECT pg_temp.claims(NULL, '');
SELECT pg_temp.expect_eq((SELECT count(*)::int FROM public.read_pairings), 1, 'a pairing of available parents is read');
RESET ROLE;
UPDATE public.read_products SET status = 'draft' WHERE id = 'c2000000-0000-0000-0000-000000000004';
SELECT pg_temp.expect_eq((SELECT brand_status || '/' || product_status FROM public.read_pairings), 'available/draft', 'the product mirror follows the product');
SET LOCAL ROLE anon;
SELECT pg_temp.claims(NULL, '');
SELECT pg_temp.expect_eq((SELECT count(*)::int FROM public.read_pairings), 0, 'one hidden parent hides the pairing');
RESET ROLE;

-- 7. An owner through a mirror: the customer of an order reads its lines, and only while it is theirs
INSERT INTO public.read_orders (id, number, user_id) VALUES ('a2000000-0000-0000-0000-000000000001', 'o1', '11111111-1111-1111-1111-111111111111');
INSERT INTO public.read_order_lines (id, order_id, quantity) VALUES ('e2000000-0000-0000-0000-000000000001', 'a2000000-0000-0000-0000-000000000001', 2);
SELECT pg_temp.expect_eq((SELECT order_user_id FROM public.read_order_lines), '11111111-1111-1111-1111-111111111111', 'the line owner mirrors the order owner');
SET LOCAL ROLE authenticated;
SELECT pg_temp.claims(NULL, '11111111-1111-1111-1111-111111111111');
SELECT pg_temp.expect_eq(pg_temp.seen('read_order_lines', 'quantity'), '2', 'the customer reads the lines of their order');
SELECT pg_temp.claims(NULL, '33333333-3333-3333-3333-333333333333');
SELECT pg_temp.expect_eq(pg_temp.seen('read_order_lines', 'quantity'), '', 'another user reads none');
RESET ROLE;
UPDATE public.read_orders SET user_id = '33333333-3333-3333-3333-333333333333' WHERE number = 'o1';
SET LOCAL ROLE authenticated;
SELECT pg_temp.claims(NULL, '11111111-1111-1111-1111-111111111111');
SELECT pg_temp.expect_eq(pg_temp.seen('read_order_lines', 'quantity'), '', 'the former customer reads none once the order moved');
SELECT pg_temp.claims(NULL, '33333333-3333-3333-3333-333333333333');
SELECT pg_temp.expect_eq(pg_temp.seen('read_order_lines', 'quantity'), '2', 'the new customer reads them');
RESET ROLE;

-- 8. rowAuth and readWhen in one select policy (read_campaign_items: read user)
INSERT INTO public.read_campaigns (id, title, status) VALUES
  ('a3000000-0000-0000-0000-000000000001', 'live', 'available'),
  ('a3000000-0000-0000-0000-000000000002', 'later', 'draft');
INSERT INTO public.read_campaign_items (label, campaign_id, rule_required, rule_tier) VALUES
  ('open-live', 'a3000000-0000-0000-0000-000000000001', false, NULL),
  ('open-later', 'a3000000-0000-0000-0000-000000000002', false, NULL),
  ('pro-live', 'a3000000-0000-0000-0000-000000000001', false, 'pro');
SET LOCAL ROLE authenticated;
SELECT pg_temp.claims(NULL, '11111111-1111-1111-1111-111111111111');
SELECT pg_temp.expect_eq(pg_temp.seen('read_campaign_items', 'label'), 'open-live', 'a free user: row rule and campaign condition both hold');
SELECT pg_temp.claims(NULL, '11111111-1111-1111-1111-111111111111',
  jsonb_build_object('tier', 'pro', 'status', 'active', 'subscriptionEnd', NULL, 'updatedAt', '2026-11-30T10:00:00.000Z'));
SELECT pg_temp.expect_eq(pg_temp.seen('read_campaign_items', 'label'), 'open-live,pro-live', 'a pro user: the pro row too, never the draft campaign');
RESET ROLE;
UPDATE public.read_campaigns SET status = 'available' WHERE title = 'later';
SET LOCAL ROLE authenticated;
SELECT pg_temp.claims(NULL, '11111111-1111-1111-1111-111111111111');
SELECT pg_temp.expect_eq(pg_temp.seen('read_campaign_items', 'label'), 'open-later,open-live', 'a campaign made available shows its items');
RESET ROLE;

-- 9. Framework indexes on the rule columns (conditions, mirror references), marked
SELECT pg_temp.expect_eq(
  (SELECT string_agg(c.relname || '=' || obj_description(c.oid, 'pg_class'), ',' ORDER BY c.relname)
     FROM pg_index i JOIN pg_class c ON c.oid = i.indexrelid
    WHERE i.indrelid = 'public.read_products'::regclass AND c.relname LIKE '%rule_idx'),
  'read_products_brand_id_rule_idx=dndev:index:(brand_id),read_products_brand_status_rule_idx=dndev:index:(brand_status)',
  'read_products rule indexes');
-- The pull trigger sorts after the editable guard
SELECT pg_temp.expect_eq(
  (SELECT string_agg(tgname, ',' ORDER BY tgname) FROM pg_trigger WHERE tgrelid = 'public.read_products'::regclass AND tgname IN ('read_products_editable_guard', 'read_products_mirror_brand_status')),
  'read_products_editable_guard,read_products_mirror_brand_status',
  'guard then mirror');

SELECT 'READ RULES PASSED';
ROLLBACK;
