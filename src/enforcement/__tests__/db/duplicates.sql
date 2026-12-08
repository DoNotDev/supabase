-- packages/providers/supabase/src/enforcement/__tests__/db/duplicates.sql
-- Existing duplicates fail the migration (run.sh): without its unique index, unique_codes gets
-- two rows sharing a code (case-insensitive), then the generated SQL is replayed; it must stop
-- with the error naming the table, the key and the SELECT listing the duplicates.
\set ON_ERROR_STOP 1
BEGIN;
DROP INDEX public.unique_codes_code_unique;
INSERT INTO public.unique_codes (code) VALUES ('DUP'), ('dup');
\i /tmp/entities.sql
ROLLBACK;
