-- packages/providers/supabase/src/enforcement/__tests__/db/snapshot.sql
-- Catalog snapshot of the public schema (run.sh): tables, columns, constraints, indexes,
-- policies and their comments, triggers, functions, grants, row counts. Taken after each
-- apply of the generated SQL: two equal snapshots prove a re-apply changes nothing.
SELECT 'column', table_name, column_name, data_type, coalesce(column_default, ''), is_nullable
  FROM information_schema.columns WHERE table_schema = 'public' ORDER BY 2, 3;
SELECT 'constraint', c.conrelid::regclass::text, c.conname, pg_get_constraintdef(c.oid)
  FROM pg_constraint c JOIN pg_namespace n ON n.oid = c.connamespace WHERE n.nspname = 'public' ORDER BY 2, 3;
SELECT 'index', tablename, indexname, indexdef, coalesce(obj_description(format('public.%I', indexname)::regclass, 'pg_class'), '')
  FROM pg_indexes WHERE schemaname = 'public' ORDER BY 2, 3;
SELECT 'policy', c.relname, p.polname, p.polcmd, p.polpermissive, p.polroles::text,
       coalesce(pg_get_expr(p.polqual, p.polrelid), ''), coalesce(pg_get_expr(p.polwithcheck, p.polrelid), ''),
       coalesce(obj_description(p.oid, 'pg_policy'), '')
  FROM pg_policy p JOIN pg_class c ON c.oid = p.polrelid JOIN pg_namespace n ON n.oid = c.relnamespace
 WHERE n.nspname = 'public' ORDER BY 2, 3;
SELECT 'rls', c.relname, c.relrowsecurity
  FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'public' AND c.relkind = 'r' ORDER BY 2;
SELECT 'trigger', t.tgrelid::regclass::text, t.tgname, pg_get_triggerdef(t.oid)
  FROM pg_trigger t JOIN pg_class c ON c.oid = t.tgrelid JOIN pg_namespace n ON n.oid = c.relnamespace
 WHERE n.nspname = 'public' AND NOT t.tgisinternal ORDER BY 2, 3;
SELECT 'function', p.proname, md5(pg_get_functiondef(p.oid))
  FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace WHERE n.nspname = 'public' ORDER BY 2, 3;
SELECT 'table grant', table_name, grantee, privilege_type
  FROM information_schema.role_table_grants WHERE table_schema = 'public' ORDER BY 2, 3, 4;
SELECT 'column grant', table_name, column_name, grantee, privilege_type
  FROM information_schema.column_privileges WHERE table_schema = 'public' ORDER BY 2, 3, 4, 5;
SELECT 'rows', 'contract_notes', count(*) FROM public.contract_notes;
SELECT 'bucket', id, public, coalesce(file_size_limit::text, ''), coalesce(allowed_mime_types::text, '')
  FROM storage.buckets ORDER BY 2;
SELECT 'storage-policy', p.polname, p.polcmd,
       coalesce(pg_get_expr(p.polqual, p.polrelid), ''), coalesce(pg_get_expr(p.polwithcheck, p.polrelid), ''),
       coalesce(obj_description(p.oid, 'pg_policy'), '')
  FROM pg_policy p WHERE p.polrelid = 'storage.objects'::regclass ORDER BY 2;
