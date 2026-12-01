# @donotdev/supabase

## Unreleased

### Minor Changes

- Bulk rows refused by an app rule (Postgres `23514` / `P0001` whose message is `<code>` or `<code>:<detail>`, snake_case: `RAISE EXCEPTION 'publish_blocked:%' USING ERRCODE = 'check_violation'`) carry `reason: '<code>'` (`mapAppRuleReason`), translated by `@donotdev/crud` from `AppConfig.crud.errorsNamespace` (owner decision D9, 2026-12-01).
- Fix: a signed-in `add()` / insert-only `bulk()` into an entity the caller may not read (e.g. `access.create: 'guest'` / `'user'`, `access.read: 'admin'`) failed with `42501` "new row violates row-level security policy": the insert read the row back (RETURNING needs the select policy). The adapter now reads a created row back only when the caller may read it (role at or above `access.read`; below admin also a status not hidden and no row audience, from the entity registered for the collection); otherwise it inserts without read-back like a guest create (minted id, written values returned, `createdById` / `updatedById` still sent). Unregistered collections keep the read-back.
- **Breaking:** `createSupabaseChatbotCalls` removed: the chatbot (`@donotdev/ai`) stores everything through the CRUD layer on its entities (no RPC, no entity SQL).
- `SupabaseCrudAdapter` guest creates: `add()` and insert-only `bulk()` no longer refuse a write without a session ("Authentication required for this operation"); row-level security decides (the generated SQL lets `anon` insert only into `access.create: 'guest'` entities, only the id and writable columns). Without a session the adapter mints the id (`crypto.randomUUID()`), omits `createdById` / `updatedById` and does not read the row back (RETURNING needs the select policy a guest usually fails): `add()` returns the id and the written values filtered for the guest role; bulk returns the minted ids. `set`, `update`, `delete` and bulk updates / deletes still need a session.
- Postgres `23505` (unique violation: the generated `uniqueKeys` indexes, any unique constraint) is `already-exists` (`ERROR_CODES.ALREADY_EXISTS`, the code the CRUD functions' unique-key check throws; was `unknown`) for `add` / `set` / `update` and bulk failures, the database error kept in `details.originalError`.
- Write errors by code: Postgres `42501` (row-level security or a privilege refused the write) is `permission-denied` (was `unknown`) and `PT429` (the generated create rate limit, `Entity.rateLimit.create`) `rate-limit-exceeded`, for `add` / `set` / `update`, the database error kept in `details.originalError` / `originalMessage`; failed bulk rows carry the same `code` (`BulkFailure.code`).

### Patch Changes

- CAPTCHA (Turnstile): every call Supabase Auth gates with CAPTCHA protection sends `options.captchaToken` from `getCaptchaToken()` (`@donotdev/core`), one fresh token per call: `signInWithEmail` / `signInWithEmailAndPassword` and `reauthenticateWithPassword` (`signInWithPassword`), `createUserWithEmail` (`signUp`), `sendPasswordResetEmail` (`resetPasswordForEmail`), `sendEmailVerification` (`resend`), `sendSignInLinkToEmail` (`signInWithOtp`). Not gated, no token: `verifyEmailCode` / `verifyOtp`, OAuth, `updateUser`, refresh. Without `TURNSTILE_SITE_KEY` nothing is sent; a token failure rejects with `details.originalCode` `captcha_failed` before the call goes out.
- `SupabaseAuth.listUsers()`: every auth account (admin apps) through the callable provider and the app's `list-auth-users` edge function (`createListAuthUsers`); without a callable provider it throws with `details.originalCode` `LIST_USERS_REQUIRES_SERVER`.
- `SupabaseAuth.refreshToken()` no longer throws when Supabase discards the refresh (`AuthRefreshDiscardedError`, auth-js: another refresh, from another tab or the proxy rewriting the session cookie, or a sign-out changed the stored session during this one). auth-js treats that as a no-op; it surfaced to apps as a refresh failure. The stored session is applied and its access token returned, `null` when it was a sign-out.
- `SupabaseAuth.refreshToken()` ends the session in this browser (local sign-out, every tab: `SIGNED_OUT`, cookies removed, store signed out) before it throws, when Supabase Auth refuses the refresh because the session is over (`refresh_token_already_used`, `refresh_token_not_found`, `session_not_found`, `session_expired`, `user_not_found`, `user_banned`). A refresh token reused outside the reuse interval makes Auth revoke the whole token family; the access token still verified until it expired, so the browser stayed signed in on a session no refresh could renew and retried the dead refresh token on every page load. The error is still thrown. Other refresh errors keep the session. `signOut()` and this local end share one session-ending path.
- New `SupabasePublicReader` (`@donotdev/supabase/server`): the public reader of the framework's record readers (generated sitemap.xml, llms.txt and entity pages, Vite record pages; was a plain `SupabaseCrudAdapter`). Its `query` reads every column RLS returns to a signed-out visitor (`select=*`), keyed by the entity's field names from the schema (`availability_date` stays `availability_date`), with no role-based column choice or visibility filter: technical `status` / `updatedAt` keep feeding availability and `lastmod`. `SupabaseCrudAdapter.query` is unchanged (its role path moved to the protected `queryAs`).

## 0.1.43

### Patch Changes

- 6b68659: Fix OAuth popup flow not completing in dev: add missing redirectTo so the popup returns to the current origin instead of the production Site URL
- Updated dependencies [98d641c]
- Updated dependencies [a4c57d7]
  - @donotdev/core@0.1.43
