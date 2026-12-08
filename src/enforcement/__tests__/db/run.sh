#!/usr/bin/env bash
# Database tests of the generated access SQL (row access rule, guest inserts, create rate limit,
# owner writes, editable guard, policy marker, storage rules, read conditions and mirrors): generates the SQL of the access test entities
# exactly as `dn generate sql` does for an app (the Supabase enforcement provider), applies it on a throwaway Supabase Postgres
# container, applies it again and compares catalog snapshots (a re-apply changes nothing), runs
# access.test.sql, the access contract (contract.test.sql, generated from accessContract.ts: writes
# and reads) and readRules.test.sql (all rolled back), checks the mirror reconcile on apply, checks the policy marker (a hand-written same-name
# policy fails the apply, a policy written before the marker is adopted), then checks that a
# replay over existing duplicates fails loud (duplicates.sql).
# Usage (from the repo root): packages/providers/supabase/src/enforcement/__tests__/db/run.sh
# Needs docker and bun. Prints 'ALL ACCESS SQL TESTS PASSED'.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
IMAGE="${SUPABASE_PG_IMAGE:-public.ecr.aws/supabase/postgres:17.11.0.018}"
NAME="dndev-access-pgtest-$$"
WORK="$(mktemp -d)"
cleanup() { docker stop "$NAME" >/dev/null 2>&1 || true; rm -r "$WORK"; }
trap cleanup EXIT

SQL="$(bun "$HERE/generateSql.ts" "$WORK" | tail -1)"
docker run --rm -d --name "$NAME" -e POSTGRES_PASSWORD=postgres "$IMAGE" >/dev/null
for _ in $(seq 1 60); do docker exec "$NAME" pg_isready -U postgres -h localhost >/dev/null 2>&1 && break; /usr/bin/sleep 1; done
# The image runs its init scripts after the first ready signal; wait for the auth schema.
for _ in $(seq 1 60); do
  [ "$(docker exec "$NAME" psql -U postgres -h localhost -tAc "select count(*) from pg_proc p join pg_namespace n on n.oid = p.pronamespace where n.nspname = 'auth' and p.proname = 'uid'" 2>/dev/null)" = "1" ] && break
  /usr/bin/sleep 1
done
docker cp "$HERE/stubs.sql" "$NAME:/tmp/stubs.sql"
docker cp "$HERE/storageStub.sql" "$NAME:/tmp/storage_stub.sql"
docker cp "$HERE/storage.test.sql" "$NAME:/tmp/storage_test.sql"
docker cp "$WORK/hand_written_storage.sql" "$NAME:/tmp/hand_written_storage.sql"
# The framework's rate limiter (apps get it with the functions-supabase migrations).
TEMPLATES="$HERE/../../../../../../cli/templates/functions-supabase/supabase/migrations"
docker cp "$TEMPLATES/20250101000001_rate_limits.sql" "$NAME:/tmp/rate_limits.sql"
docker cp "$TEMPLATES/20250101000007_rate_limit_check.sql" "$NAME:/tmp/rate_limit_check.sql"
docker cp "$SQL" "$NAME:/tmp/entities.sql"
docker cp "$HERE/access.test.sql" "$NAME:/tmp/test.sql"
docker cp "$HERE/readRules.test.sql" "$NAME:/tmp/read_rules.sql"
docker cp "$WORK/contract.test.sql" "$NAME:/tmp/contract.sql"
docker cp "$HERE/snapshot.sql" "$NAME:/tmp/snapshot.sql"
psql_q() { docker exec -e PGOPTIONS='-c client_min_messages=warning' "$NAME" psql -U postgres -h localhost -v ON_ERROR_STOP=1 -q "$@"; }
# The deploy contract: the generated SQL never drops a table or a column, never deletes rows.
if grep -nE '\b(DROP (TABLE|COLUMN|SCHEMA)|TRUNCATE|DELETE FROM)\b' "$SQL"; then
  echo "FAILED: the generated SQL drops or deletes data"; exit 1
fi
docker exec "$NAME" psql -U supabase_admin -h localhost -d postgres -v ON_ERROR_STOP=1 -q -f /tmp/stubs.sql >/dev/null
docker exec "$NAME" psql -U supabase_admin -h localhost -d postgres -v ON_ERROR_STOP=1 -q -f /tmp/storage_stub.sql >/dev/null
for f in rate_limits rate_limit_check entities; do
  psql_q -f "/tmp/$f.sql" >/dev/null
done
psql_q -c "INSERT INTO public.contract_notes (body, admin_note) VALUES ('kept', 'kept')" >/dev/null
BEFORE="$(psql_q -tA -f /tmp/snapshot.sql)"
psql_q -1 -f /tmp/entities.sql >/dev/null
AFTER="$(psql_q -tA -f /tmp/snapshot.sql)"
if [ "$BEFORE" != "$AFTER" ]; then
  echo "FAILED: applying the generated SQL again changed the database:"; diff <(echo "$BEFORE") <(echo "$AFTER") || true; exit 1
fi
echo 'RE-APPLY IS A NO-OP'
psql_q -c "ALTER TABLE public.contract_notes ALTER COLUMN status SET DEFAULT 'draft'" >/dev/null
psql_q -1 -f /tmp/entities.sql >/dev/null
[ "$(psql_q -tAc "SELECT column_default FROM information_schema.columns WHERE table_schema = 'public' AND table_name = 'contract_notes' AND column_name = 'status'")" = "'draft'::text" ] \
  || { echo "FAILED: the apply replaced the status default the app set"; exit 1; }
psql_q -c "ALTER TABLE public.contract_notes ALTER COLUMN status SET DEFAULT 'available'" >/dev/null
echo 'AN APP STATUS DEFAULT SURVIVES THE APPLY'
psql_q -c "DELETE FROM public.contract_notes" >/dev/null
psql_q -tA -f /tmp/test.sql
psql_q -tA -f /tmp/contract.sql
psql_q -tA -f /tmp/read_rules.sql
# Mirrors on committed rows: the apply reconciles a mirror out of step (backfill) and touches no
# row in step; it drops a framework mirror trigger no entity declares.
psql_q -c "INSERT INTO public.read_brands (id, name) VALUES ('b9000000-0000-0000-0000-000000000001', 'kept'); INSERT INTO public.read_products (id, name, brand_id) VALUES ('c9000000-0000-0000-0000-000000000001', 'in-step', 'b9000000-0000-0000-0000-000000000001'), ('c9000000-0000-0000-0000-000000000002', 'drifted', 'b9000000-0000-0000-0000-000000000001');" >/dev/null
psql_q -c "ALTER TABLE public.read_products DISABLE TRIGGER read_products_mirror_brand_status; UPDATE public.read_products SET brand_status = 'stale' WHERE name = 'drifted'; ALTER TABLE public.read_products ENABLE TRIGGER read_products_mirror_brand_status;" >/dev/null
psql_q -c "CREATE TRIGGER read_pairings_mirror_old BEFORE INSERT ON public.read_pairings FOR EACH ROW EXECUTE PROCEDURE public.dndev_mirror_pull('brand_status', 'brand_id', 'read_brands', 'status');" >/dev/null
IN_STEP_BEFORE="$(psql_q -tA -c "SELECT updated_at FROM public.read_products WHERE name = 'in-step'")"
psql_q -1 -f /tmp/entities.sql >/dev/null
[ "$(psql_q -tA -c "SELECT brand_status FROM public.read_products WHERE name = 'drifted'")" = 'available' ] \
  || { echo "FAILED: the apply did not reconcile a mirror out of step"; exit 1; }
[ "$(psql_q -tA -c "SELECT updated_at FROM public.read_products WHERE name = 'in-step'")" = "$IN_STEP_BEFORE" ] \
  || { echo "FAILED: the apply touched a mirror row in step"; exit 1; }
[ "$(psql_q -tA -c "SELECT count(*) FROM pg_trigger WHERE tgname = 'read_pairings_mirror_old'")" = '0' ] \
  || { echo "FAILED: the apply kept a mirror trigger no entity declares"; exit 1; }
psql_q -c "DELETE FROM public.read_products WHERE id::text LIKE 'c9000000%'; DELETE FROM public.read_brands WHERE id::text LIKE 'b9000000%';" >/dev/null
echo 'MIRRORS RECONCILE ON APPLY, IN-STEP ROWS UNTOUCHED, STALE MIRROR TRIGGERS DROPPED'
psql_q -tA -f /tmp/storage_test.sql
# Storage policies: a hand-written policy naming a generated bucket stays, with a warning; a
# generated policy of a bucket no field names any more is dropped.
psql_q -c "CREATE POLICY \"Admin insert gallery\" ON storage.objects FOR INSERT WITH CHECK (bucket_id = 'gallery'); CREATE POLICY old_upload_select ON storage.objects FOR SELECT USING (bucket_id = 'old'); COMMENT ON POLICY old_upload_select ON storage.objects IS 'dndev:policy';" >/dev/null
STORAGE_OUT="$(docker exec "$NAME" psql -U postgres -h localhost -v ON_ERROR_STOP=1 -q -1 -f /tmp/entities.sql 2>&1 >/dev/null)"
echo "$STORAGE_OUT" | grep -qF 'WARNING:  dndev: storage.objects policy "Admin insert gallery" (written by hand) also grants access to bucket gallery' \
  || { echo "FAILED: no warning for the hand-written storage policy:"; echo "$STORAGE_OUT"; exit 1; }
[ "$(psql_q -tA -c "SELECT string_agg(polname, ',' ORDER BY polname) FROM pg_policy WHERE polrelid = 'storage.objects'::regclass AND polname IN ('Admin insert gallery', 'old_upload_select')")" = 'Admin insert gallery' ] \
  || { echo "FAILED: storage policies: the hand-written one must stay, the stale generated one go"; exit 1; }
[ "$(psql_q -tA -f /tmp/hand_written_storage.sql)" = 'Admin insert gallery|gallery' ] \
  || { echo "FAILED: the deploy's hand-written storage policy query"; exit 1; }
psql_q -c "DROP POLICY \"Admin insert gallery\" ON storage.objects" >/dev/null
echo 'HAND-WRITTEN STORAGE POLICIES ARE WARNED, STALE GENERATED ONES DROPPED'
# A bucket made public by hand goes back to the entity's setting (private) on the next apply.
psql_q -c "UPDATE storage.buckets SET public = true WHERE id = 'reports'" >/dev/null
psql_q -1 -f /tmp/entities.sql >/dev/null
[ "$(psql_q -tA -c "SELECT public FROM storage.buckets WHERE id = 'reports'")" = 'f' ] \
  || { echo "FAILED: the apply left the private bucket public"; exit 1; }
echo 'A PRIVATE BUCKET STAYS PRIVATE'
# Policy marker. A policy of a generated name without the marker, written before the marker
# with the generated text (here: the delete policy of earlier versions), is adopted.
psql_q -c "DROP POLICY contract_notes_delete ON public.contract_notes; CREATE POLICY contract_notes_delete ON public.contract_notes FOR DELETE USING (auth.uid() IS NOT NULL);" >/dev/null
psql_q -1 -f /tmp/entities.sql >/dev/null
[ "$(psql_q -tA -c "SELECT obj_description(p.oid, 'pg_policy') FROM pg_policy p WHERE p.polrelid = 'public.contract_notes'::regclass AND p.polname = 'contract_notes_delete'")" = 'dndev:policy' ] \
  || { echo "FAILED: the earlier generated policy was not adopted"; exit 1; }
# A policy the framework generated while the operation had another role is the framework's too:
# member_notes_update as generated for access.update 'user' (the entity is now at admin), and
# contract_notes_delete as generated for access.delete 'admin' (the entity is now at user).
psql_q -c "DROP POLICY member_notes_update ON public.member_notes; CREATE POLICY member_notes_update ON public.member_notes FOR UPDATE USING (auth.uid() IS NOT NULL); DROP POLICY contract_notes_delete ON public.contract_notes; CREATE POLICY contract_notes_delete ON public.contract_notes FOR DELETE USING ((auth.jwt()->'app_metadata'->>'role') IN ('admin', 'super'));" >/dev/null
psql_q -1 -f /tmp/entities.sql >/dev/null
[ "$(psql_q -tA -c "SELECT string_agg(obj_description(p.oid, 'pg_policy'), ',') FROM pg_policy p WHERE (p.polrelid, p.polname) IN (('public.member_notes'::regclass, 'member_notes_update'), ('public.contract_notes'::regclass, 'contract_notes_delete'))")" = 'dndev:policy,dndev:policy' ] \
  || { echo "FAILED: a policy generated for an earlier role was not adopted"; exit 1; }
echo 'EARLIER GENERATED POLICIES ARE ADOPTED'
# A hand-written one fails the apply (nothing applied), naming table, policy and the fix written
# from the live policy: drop it, create it AS RESTRICTIVE under its own name.
psql_q -c "DROP POLICY contract_notes_update ON public.contract_notes; CREATE POLICY contract_notes_update ON public.contract_notes FOR UPDATE USING (body = 'mine');" >/dev/null
if OWN_OUT="$(psql_q -1 -f /tmp/entities.sql 2>&1)"; then
  echo "FAILED: the apply replaced a hand-written policy"; exit 1
fi
FIX="DROP POLICY contract_notes_update ON public.contract_notes; CREATE POLICY contract_notes_update_custom ON public.contract_notes AS RESTRICTIVE FOR UPDATE TO public USING ((body = 'mine'::text));"
echo "$OWN_OUT" | grep -qF "dndev: table public.contract_notes has a policy contract_notes_update that the framework did not write (no dndev: marker); the generated SQL would replace it. Keep it as a restriction on top of the generated policy, under its own name (a permissive policy beside the generated one would widen it; ALTER POLICY cannot make it restrictive), in a migration, then apply again: $FIX" \
  || { echo "FAILED: unexpected hand-written policy error:"; echo "$OWN_OUT"; exit 1; }
[ "$(psql_q -tA -c "SELECT pg_get_expr(p.polqual, p.polrelid) FROM pg_policy p WHERE p.polrelid = 'public.contract_notes'::regclass AND p.polname = 'contract_notes_update'")" = "(body = 'mine'::text)" ] \
  || { echo "FAILED: the failed apply changed the hand-written policy"; exit 1; }
psql_q -1 -c "$FIX" >/dev/null
psql_q -1 -f /tmp/entities.sql >/dev/null
[ "$(psql_q -tA -c "SELECT string_agg(p.polname || ':' || p.polpermissive, ',' ORDER BY p.polname) FROM pg_policy p WHERE p.polrelid = 'public.contract_notes'::regclass AND p.polname IN ('contract_notes_update', 'contract_notes_update_custom')")" = 'contract_notes_update:true,contract_notes_update_custom:false' ] \
  || { echo "FAILED: the generated policy and the restrictive hand-written one should both exist"; exit 1; }
# Both apply: the owner updates their row only where the hand-written rule holds, another user none.
cat > "$WORK/restrictive.sql" <<'SQL'
BEGIN;
INSERT INTO public.contract_notes (id, created_by_id, body) VALUES
  ('f0000000-0000-0000-0000-000000000001', '11111111-1111-1111-1111-111111111111', 'mine'),
  ('f0000000-0000-0000-0000-000000000002', '11111111-1111-1111-1111-111111111111', 'other'),
  ('f0000000-0000-0000-0000-000000000003', '33333333-3333-3333-3333-333333333333', 'mine');
SET LOCAL ROLE authenticated;
SELECT set_config('request.jwt.claims', '{"sub":"11111111-1111-1111-1111-111111111111","role":"authenticated"}', true) IS NULL,
       set_config('request.jwt.claim.sub', '11111111-1111-1111-1111-111111111111', true) IS NULL;
WITH changed AS (UPDATE public.contract_notes SET user_note = 'x' WHERE id::text LIKE 'f0000000%' RETURNING id) SELECT string_agg(right(id::text, 1), ',') FROM changed;
ROLLBACK;
SQL
docker cp "$WORK/restrictive.sql" "$NAME:/tmp/restrictive.sql"
OWNED="$(psql_q -tA -f /tmp/restrictive.sql)"
[ "$(echo "$OWNED" | tail -1)" = '1' ] \
  || { echo "FAILED: with the restrictive policy the owner should update only row 1, got: $OWNED"; exit 1; }
echo 'A HAND-WRITTEN SAME-NAME POLICY FAILS THE APPLY, ITS RESTRICTIVE FIX KEEPS BOTH RULES'
# The deploy's apply (apply.sql: one transaction under lock_timeout) behind a long transaction on an
# entity table fails within the timeout, nothing applied, instead of queueing every query behind it.
docker cp "$WORK/apply.sql" "$NAME:/tmp/apply.sql"
docker exec -d "$NAME" psql -U postgres -h localhost -c "BEGIN; LOCK TABLE public.contract_notes IN ACCESS SHARE MODE; SELECT pg_sleep(60); COMMIT;"
for _ in $(seq 1 30); do
  [ "$(psql_q -tA -c "SELECT count(*) FROM pg_locks l JOIN pg_class c ON c.oid = l.relation WHERE c.relname = 'contract_notes' AND l.granted AND l.pid <> pg_backend_pid()")" != '0' ] && break
  /usr/bin/sleep 1
done
LOCK_START="$(date +%s)"
if LOCK_OUT="$(psql_q -f /tmp/apply.sql 2>&1)"; then
  echo "FAILED: the apply ran through a held lock"; exit 1
fi
LOCK_SECONDS=$(( $(date +%s) - LOCK_START ))
psql_q -tA -c "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE query LIKE '%pg_sleep(60)%' AND pid <> pg_backend_pid()" >/dev/null
echo "$LOCK_OUT" | grep -qF 'canceling statement due to lock timeout' \
  || { echo "FAILED: unexpected apply error behind a lock:"; echo "$LOCK_OUT"; exit 1; }
[ "$LOCK_SECONDS" -lt 30 ] || { echo "FAILED: the apply waited ${LOCK_SECONDS}s for the lock"; exit 1; }
echo "THE APPLY GIVES UP ON A BUSY TABLE (${LOCK_SECONDS}s)"
# Existing duplicates: replaying the generated SQL must fail loud, with the SELECT that lists them.
docker cp "$HERE/duplicates.sql" "$NAME:/tmp/duplicates.sql"
if DUP_OUT="$(docker exec -e PGOPTIONS='-c client_min_messages=warning' "$NAME" psql -U postgres -h localhost -q -f /tmp/duplicates.sql 2>&1)"; then
  echo "FAILED: the migration accepted existing duplicates"; exit 1
fi
echo "$DUP_OUT" | grep -q "Table unique_codes has rows sharing the unique key (code) of its entity: unique index unique_codes_code_unique cannot be created. List them with: SELECT lower(code), count(\*) AS row_count, array_agg(id) AS ids FROM public.\"unique_codes\" WHERE code <> '' AND status <> 'deleted' GROUP BY lower(code) HAVING count(\*) > 1;" \
  || { echo "FAILED: unexpected duplicates error:"; echo "$DUP_OUT"; exit 1; }
echo 'EXISTING DUPLICATES FAIL THE MIGRATION'
