// packages/providers/supabase/src/enforcement/sqlMarker.ts

/**
 * @fileoverview Marker of framework-made database objects
 * @description Every database object the SQL generator owns and may replace on a later
 * run carries a comment starting with {@link FRAMEWORK_MARKER}: unique indexes
 * (`dndev:unique:<definition>`, sqlUniqueKeys.ts) and RLS policies (`dndev:policy`). An
 * object of a generated name without it was written by hand: the generated SQL never
 * replaces it silently.
 *
 * @version 0.1.0
 * @since 0.3.1
 * @author AMBROISE PARK Consulting
 */

/** Comment prefix of every database object the generator owns. */
export const FRAMEWORK_MARKER = 'dndev:';

/** Comment of a generated RLS policy. */
export const POLICY_MARKER = `${FRAMEWORK_MARKER}policy`;
