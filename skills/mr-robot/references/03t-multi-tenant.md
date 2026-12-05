# 03t — Multi-tenant SaaS isolation (CWE-639/653/284 · API1/API5 · A01:2025)

Generic BOLA asks "can I read another user's object?" Tenancy asks "can I
cross the **org/workspace** wall?" Shared indexes, stale JWTs after org-switch,
and tenant-admin vs platform-admin confusion are the usual cracks. **Load when**
Phase 1 finds `tenant_id` / `org_id` / `workspace_id` / `account_id`, RLS
policies, subdomain-per-tenant routing, or multi-workspace session switchers.

**Do not duplicate** generic IDOR recipes in [03b](03b-auth-gateway.md) — focus
on the **tenant boundary**. Cross-link 03b for object-level checks inside one
tenant.

**Active:** localhost + two test tenants/accounts the user owns. ≤12 requests
per section.

## 0. Inventory (Phase 1 feed)

- **Detect:** columns/claims `tenant_id`, `org_id`, `workspace_id`,
  `account_id`, `team_id`; middleware `setTenant` / `current_org`; Postgres RLS
  (`CREATE POLICY`, `SET app.tenant`); schemas-per-tenant; subdomain routing
  (`org.example.com`); headers `X-Tenant-Id` / `X-Org-Id` trusted from client.
- **Detect (authz):** roles `owner` / `admin` / `member` scoped to org;
  platform `superadmin` routes; invite/accept-invite flows.
- **Output:** for each API family, where the tenant key is taken from (JWT vs
  path vs header vs Host) — that source is what §1–4 attack.

## 1. Cross-tenant object access (CWE-639)

- **Detect:** handlers that authorize by object id alone without constraining
  `WHERE tenant_id = current_tenant`; client-supplied `org_id` in body/query
  that overrides the session tenant; GraphQL nodes without tenant in the
  resolver filter.
- **Verify:** same user session, swap only the tenant/org id (path, header, or
  claim) while keeping a foreign object id — or keep tenant claim and swap
  object ids belonging to another tenant.
- **Prove (≤12 req, two fixture tenants):** as tenant A, read/update one
  marker object of tenant B. One bit of proof is enough — stop (no bulk
  enumeration). Tag `tenant-isolation` + `authz-bypass` / `api-bola`.
- **Impact:** cross-org data breach — usually high/critical.

## 2. Shared-resource leaks (CWE-653/200)

- **Detect:** S3/GCS prefixes without tenant segment; Redis/cache keys missing
  tenant; search indexes (ES/Meilisearch/Postgres FTS) querying without tenant
  filter; signed URLs that omit tenant claim; queues where workers process any
  tenant's job without re-check.
- **Verify:** object key / cache key / query from tenant A can resolve tenant B
  material.
- **Prove:** one foreign key/URL from A's session → B's marker object, or
  source quote of the missing filter. Prefer source when live data is thin.
- **Impact:** silent cross-tenant read via infrastructure — `tenant-isolation`
  + `data-exposure`.

## 3. Org-switch & invite bugs (CWE-613/384)

- **Detect:** org-switch endpoints that change UI cookie but leave JWT
  `org_id` stale (or the reverse); accept-invite tokens reusable; invite that
  elevates to owner without email verify; switch without re-binding CSRF /
  session.
- **Verify:** after switch to org B, can APIs still act as org A (or gain B
  without membership)? Replay invite token twice.
- **Prove (≤8 req):** switch + one privileged call; invite replay once.
  Tag `tenant-isolation` / `authz-bypass`.
- **Impact:** act in an org you left — or join as admin via replay.

## 4. Platform-admin vs tenant-admin (CWE-269 · BFLA)

- **Detect:** routes under `/admin` / `/internal` / `superuser` gated only by
  `role=admin` when tenant-admins also have that string; missing `is_staff` /
  `platform_admin` claim; support-tool impersonation without step-up.
- **Verify:** tenant-admin token calling platform-only actions (list all orgs,
  global feature flags, billing across tenants).
- **Prove:** one denied-expected call that succeeds with tenant-admin creds.
  Tag `tenant-isolation` + `authz-bypass` (BFLA).
- **Impact:** single-tenant compromise → platform-wide.

## 5. Tenant key injection & Host routing

- **Detect:** raw SQL/ORM where `tenant_id` is concatenated from input;
  Host-header / subdomain taken as tenant without mapping table; ability to
  set `X-Tenant-Id` to another org while authenticated as A.
- **Verify:** attacker-controlled tenant key reaches the query filter as a
  *different* tenant than the session subject.
- **Prove:** header/Host swap with marker — must 403. Pairs with Host issues
  in [03i](03i-http-protocol.md) / reset poisoning in [03b](03b-auth-gateway.md)
  and [03u](03u-messaging-channels.md).
- **Impact:** authz bypass via routing — same grade as §1.

## Probe discipline

- Two local tenants / test accounts only; never probe customer tenants.
- ≤12 requests per section; stop after one confirmed cross-tenant bit.
- No bulk dump of foreign tenant data — mechanism proof only.
- Source RLS/policy quote can confirm without live traffic when the policy
  clearly omits tenant for a sensitive table.

## Chaining ideas (Phase 4/5)

Cross-tenant read (§1) + payment webhook forge (03r) → credit foreign org ·
shared search index (§2) + XS-leak (03o) → confirm foreign emails · org-switch
stale JWT (§3) + BFLA (§4) → platform admin from member invite · Host tenant
routing (§5) + reset link (03u) → account takeover in victim org.

## References

- OWASP API1 BOLA / API5 BFLA applied to org boundaries
- Postgres RLS patterns; multi-tenant SaaS authz checklists
- Related: [03b](03b-auth-gateway.md) object IDOR · [03e](03e-business-logic.md)
  flows · [03r](03r-payments.md) money across tenants ·
  [03q](03q-cloud-iam.md) shared buckets ·
  [06-remediation.md](06-remediation.md) § Multi-tenant
