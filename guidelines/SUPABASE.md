# Supabase

**From zero to a working Supabase backend. Covers Auth, PostgreSQL, Storage, Edge Functions, and deployment.**

---

## Step 1: Run Coach + Fill .env

```bash
dndev coach
```

This prints a numbered checklist of what to configure. For Supabase, you'll need:
- **Project URL** and **public key** - paste into your app's `.env`
- **service_role key** - paste into `.dndev.secrets` at project root
- **Access token** - paste into `.dndev.secrets` (needed for DB migrations via Management API)

Where to get them:
- URL + public key + service_role key: [Supabase Dashboard](https://supabase.com/dashboard) > your project > **Settings > API**
- Access token: [supabase.com/dashboard/account/tokens](https://supabase.com/dashboard/account/tokens) (account-level, not project-level)

Then deploy:

```bash
dndev deploy
```

---

## Step 2: Generate Tables from Entities

`dndev uat` and `dndev deploy` build the PostgreSQL schema from your entity definitions and apply it.

**What it does:**
- Discovers entities (e.g. in `entities/` or your configured entity directory)
- For each entity: `CREATE TABLE` with columns mapped from field types (text, number, boolean, timestamptz, uuid, jsonb, etc.)
- Adds technical columns: `id` (uuid, default `gen_random_uuid()`), `user_id`, `created_at`, `updated_at` (with `DEFAULT now()`), `created_by_id`, `updated_by_id`, `status`
- Enables **Row Level Security (RLS)** and creates policies so rows are scoped by `auth.uid() = user_id`
- Adds a trigger so `updated_at` is set automatically on every `UPDATE`
- Writes the storage rules of upload fields (see "Storage Rules (generated)")
- Adds an audit trigger (`set_audit_fields`, `SECURITY INVOKER`): `updated_by_id = auth.uid()` on every write. A direct PostgREST write (role `anon` / `authenticated`) cannot set creation metadata: INSERT stamps `created_by_id = auth.uid()` and `created_at = now()`, UPDATE keeps the original values. Trusted roles (`service_role`, `SECURITY DEFINER` RPCs, migrations) keep what they write (imports, explicit attribution, erasure)

---

## Step 3: Apply Migrations

`dndev deploy` applies your migrations.

---

## Step 4: Enable Supabase Services

Go to the Supabase Dashboard and configure:

**Authentication** (enabled by default on new projects):
- Authentication > Providers > Verify Email is enabled
- Add OAuth providers if needed (Google, GitHub, etc.)

**Storage** (only if your app uploads files):
- Public uploads: nothing to set up. The entity SQL creates each bucket an upload field names and its policies ("Storage Rules (generated)"); the provider is `new SupabaseStorageAdapter(supabase)`.
- Private files (file / document fields with `options.fieldSpecific.private: true`): the field names its bucket (`fieldSpecific.bucket`, default `private`); `dndev deploy` creates it with **Public** off, SELECT for the field's `visibility` role (signing a URL needs it) and INSERT / UPDATE / DELETE for its `editable` role. Private files are read through short-lived signed URLs only. `new SupabaseStorageAdapter(supabase)` takes no bucket.

---

## Auth Claims and Access Subscriptions

Authorization uses trusted `app_metadata` only (`raw_app_meta_data` in SQL). Editable `user_metadata` supplies profile name/avatar, not roles or grants. A signed-in user without an explicit application role defaults to `user`.

Auth owns the canonical `SubscriptionClaimsSchema` in core, independently of billing. Store access at `app_metadata.subscription`, exposed as `AuthUser.customClaims.subscription`. Required: `tier`, `status`, `subscriptionEnd` (ISO timestamp or null), `updatedAt` (ISO timestamp). `features` and `isDefault` are optional. Optional nullable `subscriptionId` / `customerId` and optional `cancelAtPeriodEnd` are deprecated billing projections; never fabricate them for generic access.

### Server-only grant / revoke

The caller must authenticate and authorize the actor for the target `uid` before invoking this helper. The server secret must never reach a browser or an unguarded endpoint.

```typescript
import * as v from 'valibot';
import { SubscriptionClaimsSchema } from '@donotdev/core/server';
import {
  createServerClient,
  SupabaseServerAuthAdapter,
} from '@donotdev/supabase/server';

async function writeAccess(
  url: string,
  serverSecret: string,
  uid: string,
  tier: 'pro' | 'free',
): Promise<void> {
  await new SupabaseServerAuthAdapter(createServerClient(url, serverSecret))
    .setCustomClaims(uid, {
      subscription: v.parse(SubscriptionClaimsSchema, {
        tier,
        status: 'active',
        subscriptionEnd: null,
        updatedAt: new Date().toISOString(),
      }),
    });
}
```

Use `pro` to grant, `free` to revoke. `setCustomClaims` merges top-level app metadata, preserving unrelated keys; send the **complete** nested subscription. Omitting the key leaves the grant intact. `{ subscription: null }` explicitly clears its value under merge and resolves to free; prefer a complete free object without billing IDs. Self-service claims functions block subscription updates.

After the write, explicitly sync the affected browser:

```typescript
import { getProvider } from '@donotdev/core';

const token = await getProvider('auth').refreshToken();
if (token === null) throw new Error('Auth refresh failed');
```

`refreshToken()` throws on provider error (e.g. Supabase `refresh_token_not_found`, wrapped with the original reason) and returns `null` only when the auth state changed during the refresh (sign-out, account switch) or no session exists. The existing provider method applies canonical auth state before successful resolution; there is no `useAuth` refresh selector. A server setter cannot remotely force another user's browser to refresh.

Absent/null subscription resolves to deterministic free. Malformed present claims fail/deny, not silently retain access; a flat `app_metadata.tier` is not a migration fallback. Tier guards/provider `hasTier()` are hierarchical and status-blind: they compare the declared tier, not `isActive` or expiry. Unknown/unconfigured tiers deny. `isActive` checks only `status === 'active'`; `subscriptionEnd` is not auto-enforced. Existing legacy/custom status strings remain accepted. Revoke by lowering/removing tier, not by changing status alone.

### Next proxy, SSR and revocation limits

With cookie sessions, the generated page proxy verifies every authenticated page request, refreshes expired tokens as needed, and forwards cookies whose user/claims are bound to that verified result. Documents (`Sec-Fetch-Mode: navigate`, or no Fetch Metadata) and every non-GET/HEAD request (Server Actions, including multipart / urlencoded POSTs without `Next-Action`): Auth `getUser()` (network round trip, current user record). Client-router fetches (GET/HEAD, `Sec-Fetch-Mode` not `navigate`: RSC soft navigations, prefetches): `getClaims()`, the token signature checked locally against the project's cached JWKS; the forwarded user is built from the verified claims only (no `email_confirmed_at`, so `emailVerified` is false there). Staleness bound: a profile change (`updateUserProfile`, metadata) shows up on soft navigations within one access-token lifetime (Auth JWT expiry, default 3600 s), or at once on the next document load; a revoked session stays valid until the token expires. Local verification needs asymmetric JWT signing keys; on the legacy HS256 secret `getClaims()` calls Auth (same verdict, no latency gain). Next strips its `RSC` / `Next-Router-Prefetch` headers before the proxy, hence the Fetch Metadata signal. On outage it removes unverified render identity from the forwarded request while retaining browser cookies. Never globally cache personal auth.

`AuthSessionSnapshot.userSubscription` supplies display-only request-local context during initialization; never seed singleton auth identity from SSR. Protected server operations require fresh trusted authorization. `getUser()` verification does **not** guarantee JWT revocation everywhere: direct RLS using `auth.jwt()` can see stale claims until token refresh/expiry. Immediate revocation requires an authoritative policy at the protected server/database operation; a page guard or browser refresh alone is insufficient.

---

## Edge Functions

Supabase Edge Functions run on Deno at the edge. If you selected functions during scaffolding, they're in `supabase/functions/`.

### CRUD Functions (one line)

```typescript
// supabase/functions/crud/index.ts
import * as entities from '../_shared/entities.ts';
import { createSupabaseCrudFunctions } from '@donotdev/functions/supabase';

const { serve } = createSupabaseCrudFunctions(entities);
Deno.serve(serve);
```

**Result:** Auto-generates create, get, list, update, delete, aggregate, and bulk handlers for each entity. The dispatcher routes via `_functionName` in the request body.

### Bulk (multi-row writes, partial success)

`SupabaseCrudAdapter.bulk()` writes directly through PostgREST under RLS — the same path as `add` / `update` / `delete`. No edge function, no migration.

```typescript
const result = await crudAdapter.bulk('products', {
  updates: ids.map((id) => ({ id, patch: { size: '50 ml' } })),
  deletes: ['p9'],
});
// → { insertedIds: [], updatedIds: [...written], deletedIds: [], failed: [{ op: 'delete', id: 'p9', error: '…' }] }
```

**Contract:**
- Partial success: rows that are written stay written; rows that are not are returned in `failed` with the reason (no rollback).
- Requests: deletes `.delete().in(id, ids)`, inserts one array insert, updates grouped by identical patch (`.update(patch).in(id, ids)`; one value on N rows = one request). Ids chunked by 100, 6 requests in flight.
- Rows RLS skips or that do not exist are not returned by the write and are reported failed ("affected 0 rows"), like `update()` / `delete()`.
- Session required for updates and deletes (nothing written without one); inserts alone run without a session as guest creates (see "Guest Writes and the Create Rate Limit"); `createdById` / `updatedById` stamped when signed in; timestamps left to the DB; camelCase → snake_case mapping as for single-row writes. Failed rows carry `code` when the database refused them (`permission-denied`) or the create rate limit did (`rate-limit-exceeded`).
- Id collisions (same id in `updates` + `deletes`, or `inserts` + `updates`) reject up-front with `BulkCollisionError` before any write. Empty bulk (`{}`) is a no-op.

Server side, `createSupabaseCrudFunctions` still registers a `bulk_${collection}` edge handler (transactional, `crud_bulk` RPC migration) for server code that needs one transaction; the client adapter does not use it. The handler reads the stored status of each updated row before the RPC (it picks the patch's schema) and passes it as `p_expected_statuses`; `crud_bulk` locks the rows and rejects the whole bulk (`unavailable`, nothing written) when a status changed in between. Needs migration `20250101000006_crud_bulk_status_guard.sql` (5-argument `crud_bulk`, also fixes updates/deletes on `uuid` ids); apps created before it copy it from `packages/cli/templates/functions-supabase/supabase/migrations/`.

Edge Function rate limiting (`createSupabaseHandler`) calls the `public.rate_limit_check` RPC: migration `20250101000007_rate_limit_check.sql` (service_role only). Without it the limiter fails closed and every Edge Function call answers 429; apps created before it copy it from the same templates folder.

### Custom Functions (typed)

For single-operation, schema-validated endpoints (one handler, one schema):

```typescript
// supabase/functions/my-function/index.ts
import * as v from 'valibot';
import { createSupabaseHandler } from '@donotdev/functions/supabase';

const schema = v.object({ productId: v.string() });

export default createSupabaseHandler(
  'get_product_details',
  schema,
  async (data, ctx) => {
    const { data: product } = await ctx.supabaseAdmin
      .from('products')
      .select('*')
      .eq('id', data.productId)
      .single();
    return product;
  },
  'user'  // requiredRole (default)
);
```

**Context:** `ctx.uid`, `ctx.userRole`, `ctx.supabaseAdmin` (service role), `ctx.supabaseCaller()` (the caller's own access, row-level security: their token, a guest the anon key `SUPABASE_ANON_KEY`). Rate limiting, metrics, auth, schema validation included.

Every caller needs a user session by default (`requiredRole` `'guest'` alone admits any signed-in role, anonymous sign-ins included). To let callers without a session in, pass `'guest'` and the guest option with their limit (6th argument, `SupabaseHandlerOptions`):

```typescript
export default createSupabaseHandler('ask', schema, handler, 'guest', undefined, {
  guests: { rateLimit: { maxAttempts: 10, windowMs: 60_000, blockDurationMs: 60_000 } },
});
```

A guest is a caller with no bearer, or whose bearer is not a user access token (the project's anon or publishable key, which supabase-js sends when nobody is signed in; `isUserAccessToken`, `@donotdev/core/server`): `ctx.uid` is `GUEST_UID` (`'guest'`), `ctx.userRole` `'guest'`, limited per client IP (`getClientIp`: the rightmost `x-forwarded-for` entry, then `cf-connecting-ip`; key `rateLimitKey(operation, caller)`). A user token is still verified: invalid or expired answers 401, never a guest. On publishable keys a guest's call carries no `Authorization` header, which the gateway's JWT check refuses: set `verify_jwt = false` for that function in `supabase/config.toml`.

### Custom Functions (lightweight)

For multi-action functions, webhooks, AI chat, or anything that needs raw `Request` access:

```typescript
// supabase/functions/my-function/index.ts
import { createEdgeFunction } from '@donotdev/functions/supabase';

// Auth required (default)
Deno.serve(createEdgeFunction(async (req, ctx) => {
  const body = await req.json();

  if (body.action === 'list') {
    const { data } = await ctx.supabaseAdmin.from('items').select('*');
    return ctx.json({ items: data });
  }

  return ctx.error('Unknown action');
}));
```

**Context:** `ctx.user` (`{ id, email }` or null), `ctx.supabaseAdmin` (service role), `ctx.userClient` (RLS-scoped), `ctx.json()`, `ctx.error()`, `ctx.respond()`.

```typescript
// No auth (public endpoint)
Deno.serve(createEdgeFunction(async (req, ctx) => {
  return ctx.json({ public: true });
}, { requireAuth: false }));

// Webhook with custom auth header
Deno.serve(createEdgeFunction(async (req, ctx) => {
  const sig = req.headers.get('stripe-signature');
  if (!sig) return ctx.error('Missing signature', 401);
  // verify signature, handle event...
  return ctx.json({ received: true });
}, { requireAuth: false, extraHeaders: ['stripe-signature'] }));
```

Both `createSupabaseHandler` and `createEdgeFunction` handle CORS, OPTIONS preflight, and method checking. Never manually define `CORS_HEADERS` in edge functions.

### Admin User Listing

`useAuthUsers()` / `useAuth('listUsers')` (`@donotdev/auth`) call the admin-only `list-auth-users` edge function, which reads every account from `auth.admin.listUsers` (no view, no copy). Non-admins get 403.

```typescript
// supabase/functions/list-auth-users/index.ts
import { createListAuthUsers } from '@donotdev/functions/supabase';
Deno.serve(createListAuthUsers());
```

### Deploy Edge Functions

```bash
dndev deploy
```

---

### Chatbot (`@donotdev/ai`)

The decision-tree bot stores its documents, releases and turns through the CRUD layer only: three framework entities (`@donotdev/ai/entities`) that `dndev uat` / `dndev deploy` include when the app config has `ai.chatbot` (row access rule `access.rowAuth` on releases, guest creates with a create rate limit on turns, generated like any entity). This package ships nothing chatbot-specific; the bot's typed-text router is the `chatbot-route` Edge Function (`createChatRouteFunction`, `@donotdev/functions/supabase`), called through the callable provider. Setup: `packages/features/ai/guidelines/CHATBOT.md` §11.

## Adapter Behavior (DB-Managed Timestamps)

Tables use **snake_case** column names and **timestamptz** for `created_at` / `updated_at`. The framework expects **camelCase** and **ISO date strings** in the app.

The **Supabase CRUD adapter** handles this automatically:

| Direction | Behavior |
|-----------|----------|
| **Read** (get, query, subscribe) | Rows from Supabase are normalized: snake_case to camelCase (e.g. `created_at` to `createdAt`), and timestamp columns are converted to ISO strings. Your UI receives the same shape as with Firebase. |
| **Write** (add, set, update) | The adapter does **not** send `createdAt` / `updatedAt` (or snake equivalents). The database sets them via `DEFAULT now()` and the `updated_at` trigger. |

You never set timestamps in app code - the DB owns them.

## Guest Writes and the Create Rate Limit

- **Guest creates.** An entity with `access.create: 'guest'` accepts rows from visitors without a session: `add()` and insert-only `bulk()` do not refuse them client-side, row-level security decides. The generated SQL revokes `INSERT` from `anon` on every table and grants it back on guest-create entities only, for `id` and the writable columns (never `created_*` / `updated_*`: the audit trigger stamps them, `created_by_id` stays NULL). The adapter mints the id and does not read the row back (a guest may not read what they create; RETURNING needs the select policy): `add()` returns the id and the written values. `set`, `update`, `delete` and bulk updates / deletes still need a session.
- **No read-back of rows the caller may not read.** A signed-in create reads the row back only when the caller may read it (`access.read`, and below admin a visible status and no row access rule); otherwise it inserts without read-back, like a guest (RETURNING a row the select policy hides fails the whole insert with `42501`). `add()` then returns the minted id and the written values.
- **Create rate limit.** `rateLimit: { create: { max, windowSeconds } }` on the entity: a generated `BEFORE INSERT` trigger (`public.dndev_create_rate_limit`) counts each created row in the framework's `public.rate_limit_check`, per login (`<table>:create:uid:<id>`), else per client IP (`<table>:create:ip:<ip>`: rightmost `x-forwarded-for`, then `cf-connecting-ip`, then `unknown`). `max` rows pass per window; the next insert fails with SQLSTATE `PT429` (HTTP 429). Only `anon` / `authenticated` requests count; server code (service key, migrations) is not limited. Needs migrations `20250101000001_rate_limits.sql` and `20250101000007_rate_limit_check.sql` (functions-supabase templates); without them inserts into the table fail.
- **Errors, by code.** Postgres `42501` (row-level security or a privilege refused the write) → `DoNotDevError` `permission-denied`; `PT429` → `rate-limit-exceeded` (`ERROR_CODES.RATE_LIMIT_EXCEEDED`); `23505` (duplicate of a unique key: the generated `uniqueKeys` indexes, any unique constraint) → `already-exists` (`ERROR_CODES.ALREADY_EXISTS`); the database error stays in `details.originalError` / `originalMessage`. Bulk failures carry the same `code`.
- **Owner read** (`ownership.ownerFields`) is generated into the select policy: a caller also reads the rows whose owner column holds their id (read only; see `docs/architecture/CRUD_AND_ENTITIES.md`, "Supabase: owner read in the select policy").
- **Rows with their own access rule** (`access.rowAuth`) are generated into the select policy from the session claims (`app_metadata.role`, `app_metadata.subscription`): see the CRUD guide and `docs/architecture/CRUD_AND_ENTITIES.md` ("Row Access Rule").
- **Read conditions and mirror fields** (`access.readWhen`, field `mirror`): see "Read conditions and mirror fields" below.

## Read conditions and mirror fields

- **Policy.** `access.readWhen` conditions are AND-ed into the one generated `<table>_select` (no restrictive policy): `USING ((status NOT IN ('draft', 'deleted') [AND rowAuth] AND brand_status = 'available' AND ends_on >= (now() AT TIME ZONE 'Europe/Paris')::date) OR <admin>) [OR <owner>]`. The database clock decides; the client adapter adds no filter. The policy without the conditions is adopted as an earlier generated shape. One index per condition column and per mirror reference column (`<table>_<column>_rule_idx`, comment `dndev:index:(<column>)`; a same-name index you wrote is left with a warning).
- **Mirrors.** Per mirror field: `<child>_mirror_<column>` (`BEFORE INSERT OR UPDATE` on the child, `public.dndev_mirror_pull`: sets the column from the referenced row) and `<parent>_mirror_<child>_<column>` (`AFTER UPDATE OF <field> OR DELETE` on the parent, `public.dndev_mirror_push`: updates the children whose value differs, empties them when the parent is deleted). Both functions are `SECURITY DEFINER` with `search_path = ''`: a brand owner hiding their brand updates its products even without any right on products. A client sending a mirror value: `DN403` below admin (the editable guard fires first), overwritten for an admin. Every apply runs the reconcile (`UPDATE child c SET col = p.field FROM parent p WHERE p.id = c.via AND c.col IS DISTINCT FROM p.field`, then orphans set NULL): the first deploy fills the new column; later applies touch no row. Mirror triggers of the framework that no entity declares are dropped on a whole apply. Reconcile and push updates are writes (the audit trigger moves `updated_at`).
- **Checks when the SQL is built.** The referenced entity and field exist, same value kind, the source is not a mirror, the mirror is not readable by more callers than its source (exempt: pinned by a `readWhen` `==` literal on an entity without owners).
- **Edge functions** (service role, no policy): `list` / `listCard` / `aggregate` add `readFilterOf` clauses, `get` runs `assertCanRead`, `createEntityStore` reads filter by default (`includeHidden: true` bypasses).
- **Migrating a hand-written policy** (e.g. `products_select` joining `brands`): declare the mirror and `readWhen` on the entity; one migration `DROP POLICY "products_select" ON "products";`; deploy (migration first, then the entity SQL: between the two nobody below the table owner reads the table, seconds, fail closed). A view that joined the parent can read the mirror column instead.

## Write Access in the Database (0.3.16)

- **Applied on every backend deploy.** `dndev deploy` with a backend scope (`functions`, `both`, `all`; menu "Backend only (Supabase)"), on the app that holds `supabase/migrations`, pushes the pending migrations, then applies the entity SQL in one transaction through the Management API: re-runnable, never drops a table, a column or a row; a refusal rolls it back and stops the deploy. It holds `ACCESS EXCLUSIVE` on every entity table (and `storage.objects` with storage rules) until it commits, under `SET LOCAL lock_timeout = '5s'` (`ENTITY_SQL_LOCK_TIMEOUT`): a table busy with a long query or transaction fails the deploy within 5 s (nothing applied; deploy again) instead of queueing every query on it behind the deploy. Needs only `SUPABASE_ACCESS_TOKEN`: the pending migrations go through the Management API too, each file in its own transaction with its history row (no Supabase CLI, no database password). A frontend deploy never touches the database.
- **Policy marker.** Generated policies carry `COMMENT ON POLICY … IS 'dndev:policy'`. Before replacing `<table>_select|insert|update|delete`, `public.dndev_claim_policy` checks the existing one: marked or equal to a policy the framework generated (the current one, one written before the marker, or one generated while the operation had another role) → replaced; anything else → the apply fails naming the table, the policy and the fix written from the live policy: `DROP POLICY <name> …; CREATE POLICY <name>_custom … AS RESTRICTIVE FOR <command> TO <roles> USING (…) WITH CHECK (…);` (a permissive policy beside the generated one would widen it; `ALTER POLICY` cannot make it restrictive).
- **Owners.** `access.update` / `access.delete` below admin: `USING` and `WITH CHECK` are `((role) AND owner) OR admin` (`ownership.ownerFields`, the owner condition of the select policy). `access.create` below admin with owner fields: the insert `WITH CHECK` is `((role) AND every owner column IS NULL OR = auth.uid()) OR admin`: no row is created for another owner (`created_by_id` is stamped with the caller by the audit trigger before the check).
- **`editable` guard.** One `BEFORE INSERT OR UPDATE` trigger per table (`<table>_editable_guard`, `public.dndev_editable_guard`), active for `anon` / `authenticated` only: a column the caller's role may not write (`editable` above their role, `create-only` on update, `false` / `generated` / technical / hidden below admin; a `computed` field follows the entity's create / update role) set on insert or changed on update raises SQLSTATE `DN403`, message `<table>_<column>_not_editable: role <role> may not write <column> on <insert|update> (rule: <rule>)`, `DETAIL` `{"column", "rule"}`. Status: an entity that declares `fields.status.editable` has `status` guarded too (a removal excepted) and a CHECK of its allowed statuses; with `access.delete` above `access.update`, setting `status` to `deleted` by update needs the delete role (`<table>_status_not_editable: … it deletes the row`). Not the caller's write, so not refused: on insert the column's own default (a `DEFAULT` set by a migration, a sequence or identity value this insert drew), on update a generated column (`GENERATED ALWAYS … STORED`); a default that changes at each evaluation (`random()`, `gen_random_uuid()`, `clock_timestamp()`) on a restricted column is refused below its role. The adapter maps it to `permission-denied` with `details.field` / `details.rule`, and runs the same check before sending (`assertCanWrite`). Service role, `SECURITY DEFINER` functions and migrations are not checked: server code writes locked columns.
- Migration steps (messages and fixes): CRUD guide, "Migrating to enforced write access (@donotdev/core 0.3.16)".

## Storage Rules (generated)

The entity SQL (applied by `dndev deploy`) writes the storage side of every upload field (`image`, `images`, `file`, `files`, `document`, `documents`; public and private). Uploads go straight from the browser to Storage; the bucket and its policies are the guard.

- **Bucket name: the field.** `options.fieldSpecific.bucket`, default `'uploads'` (`DEFAULT_UPLOAD_BUCKET`, `@donotdev/core`), `'private'` for private files (`DEFAULT_PRIVATE_UPLOAD_BUCKET`). The entity is the one place that names it: crud passes it with each upload and `SupabaseStorageAdapter` uploads there (the adapter takes no bucket), and the generator writes that bucket's rules. Entities are shared by every app of a project and by the generator, so they cannot disagree.
- **Bucket row** (upserted by id): `public = true` (public files, served by permanent URL) or `false` (`fieldSpecific.private: true`: signed URLs only), `file_size_limit`, `allowed_mime_types`.
  - Images: `image/webp` only (crud stores WebP); largest file `fieldSpecific.storedMaxSize`, else 1.2 bytes per pixel of the field's box (`fieldSpecific.image.maxWidth` x `maxHeight`, default 1920 x 1440: 3,317,760 bytes). 1.2 is above the worst case measured with the framework encoder at any quality (random noise, 1920 x 1440: 0.75-0.77 B/px at quality 0.85, 1.13 at quality 1.0); photos weigh 0.1-0.3 B/px.
  - Files and documents: largest file `fieldSpecific.maxSize`, else 50 MiB (files) / 25 MiB (documents), the picker's limit. Types: the MIME tokens of `fieldSpecific.accept`; any type when `accept` names an extension (`.csv`: the browser sends whatever type the OS reports) and for document fields without `accept`.
- **Policies on `storage.objects`**: `<bucket>_upload_select|insert|update|delete`, `bucket_id = '<bucket>' AND <role check>`, the role check of the table policies, for the lowest role that may write one of the bucket's fields (per field: the stricter of its `editable` rule and the entity's `access.create` / `access.update`; a locked field: admin). Uploads upsert (SELECT + INSERT + UPDATE), deletes need SELECT + DELETE. Public bucket: reads go through the public URL, no other role gets SELECT, so nobody else lists the bucket. Private bucket: SELECT also for the lowest role that sees one of its fields (the stricter of the field's `visibility` and the entity's `access.read`), as the reader signs the URL.
- **Visibility decides public or private.** An upload field not visible to guests must be `private: true` (a public bucket serves its files to anyone with the URL): generation fails otherwise, naming the field. A private field visible to guests, or with a visibility no storage policy can check (`owner`, `technical`, `hidden`), fails too. A bucket is public or private: fields sharing it must agree.
- **Several fields in one bucket** (fields of one entity or of several): one rule, the union of their types (any type if one field takes any), the largest of their sizes, the lowest of their writer roles. A bucket shared by images and documents therefore takes the documents' size and types: give the documents their own bucket to keep the image rule tight.
- **Guests never write.** An upload field guests may write fails the generation (the policies would let anyone write and delete every file of the bucket): give the field or the entity a signed-in role.
- **Existing projects.** Same marker and claim as the table policies: a hand-written policy with a generated name stops the apply (rename it). Hand-written policies with other names stay and still grant what they grant (policies add up); each hand-written storage.objects policy that names a generated bucket is reported with the `DROP POLICY` to run once the generated rule replaces it (`dndev deploy`: a warning line after the apply; a migration run by `psql`: a `WARNING`). Generated storage policies of a bucket no field names any more are dropped; buckets and files are never dropped.

---

## Environment Variables

**Client (Vite):** in `apps/<app>/.env`

| Variable | Purpose |
|----------|---------|
| `VITE_SUPABASE_URL` | Project URL (public) |
| `VITE_SUPABASE_PUBLIC_KEY` | Public key (safe in bundle) |
| `VITE_TURNSTILE_SITE_KEY` | Optional. Turnstile site key: turns on the framework CAPTCHA of Supabase Auth (widget in the auth forms, `captchaToken` on every gated call). Set it before enabling CAPTCHA protection in Supabase: AUTH.md "CAPTCHA (Turnstile)" |

**Client (Next.js):** `NEXT_PUBLIC_SUPABASE_URL` and `NEXT_PUBLIC_SUPABASE_PUBLIC_KEY` (and the optional `NEXT_PUBLIC_TURNSTILE_SITE_KEY`, as above). With `createBrowserClient` the generated `src/proxy.next.ts` reads them too: it verifies authenticated page requests (`getUser()` for documents, local `getClaims()` for RSC soft navigations and prefetches) and refreshes expired sessions as needed (`refreshSupabaseSession` from `@donotdev/supabase/server`). It throws without these env vars.

**On-demand revalidation (Next.js):** the build generates `src/app/api/dndev/revalidate/route.next.ts` (POST). A Supabase database webhook on each watched table (insert, update, delete) calls it with the header `Authorization: Bearer <DNDEV_REVALIDATE_SECRET>`; `readDatabaseWebhook` reads the body (`{ type, table, schema, record, old_record }`) and the cached pages showing the row are invalidated in every language: its entity pages (route `meta.entity` = table: the collection of the entity the page declares in PageMeta, new and old param value), every static page, `/sitemap.xml`, `/llms.txt`. Not covered: entity pages listing another table's rows (a brand page's products) and dynamic routes without an entity; they refresh on `appConfig.revalidate`. Put the webhook on public content tables only (tables of the `public` schema whose rows public pages show): every call invalidates all static pages, so a webhook on orders, carts or other high-write tables re-renders the whole site needlessly; a table outside `public` is refused (400). `DNDEV_REVALIDATE_SECRET` unset or shorter than 32 characters: every call fails (500). Server env only, never `NEXT_PUBLIC_`.

**IndexNow (Next.js, opt-in):** set `DNDEV_INDEXNOW_KEY` (8 to 128 characters, only `a-z A-Z 0-9 -`; server env, never `NEXT_PUBLIC_`) in the build and the runtime env (Vercel: both; a build run by Turbo, Vercel's default for a monorepo, sees it only when `turbo.json` lists it in the `build` task's `env`, as the app template does: otherwise `/<key>.txt` answers 404) to tell search engines at once when a row changes (Naver, Bing, Yandex, Seznam, Yep… share IndexNow submissions). The build writes the key file `public/<key>.txt` (content = the key, served at `/<key>.txt`; git-ignored by the consumer `.gitignore` `*.txt`; a previous key's file is removed). After the invalidation, the revalidation route submits the public URLs of the row's entity pages (new and old row, every language, `NEXT_PUBLIC_APP_URL` + the app's `trailingSlash`, the sitemap's form; a deleted or hidden row's URL too) to `https://api.indexnow.org/indexnow`, awaits the answer and adds it to the JSON (`indexNow: { status, urls }`). Static pages and feeds are not submitted; a table no entity route uses submits nothing. An IndexNow refusal (403 key, 422 host, 429 rate) or network error is logged and reported as `indexNow.error`; the call still answers 200 (the revalidation succeeded). Unset or empty: off. Malformed: the build fails and every call fails (500), naming the variable; set without `NEXT_PUBLIC_APP_URL`: every call fails (500).

**Server (Edge Functions, API routes):** use the same URL and `SUPABASE_SECRET_KEY` for admin operations. Never expose the service_role key to the client. Put it in `.dndev.secrets` at project root (or your host's env for production).

| Variable | Purpose |
|----------|---------|
| `SUPABASE_URL` | Project URL (set automatically by Supabase) |
| `SUPABASE_SERVICE_ROLE_KEY` | Admin key (set automatically by Supabase) |
| `SUPABASE_ANON_KEY` | Public key (set automatically by Supabase) |
| `ALLOWED_ORIGIN` | CORS origin for edge functions (default: `*`). Set to your frontend URL in production for credentialed requests (e.g. `https://myapp.com`) |

---

## Hosting the Frontend

Supabase provides **Auth, PostgreSQL, Storage, and Edge Functions**. It does **not** host your built frontend.

**Recommended: Vercel** - see the VERCEL guideline.

```bash
dndev deploy
```

For Supabase projects, `dndev deploy` deploys frontend to Vercel (via scaffolded `vercel.json`) and Edge Functions to Supabase. Make sure you've set `VITE_SUPABASE_*` in Vercel Dashboard > Environment Variables.

---

## Local Development

**Against hosted Supabase:**

```bash
dndev dev
```

The app talks to your Supabase project directly.

**Local emulation:**

```bash
dndev emu start
```

---

## Troubleshooting

**"Table not found" / "relation does not exist"**
- Run `dndev deploy`.

**"Permission denied" / RLS errors**
- Check RLS policies in Supabase Dashboard > Database > Policies
- Generated migrations include default policies - verify they were applied

**"Service role key" errors in functions**
- Put `SUPABASE_SECRET_KEY` in `.dndev.secrets` at project root (never in `VITE_*` vars)
- Get it from Supabase Dashboard > Settings > API

---

**`dndev coach` > fill `.env` + `.dndev.secrets` > `dndev deploy` > `dndev dev`. The adapter normalizes everything automatically.**
