# Design: Catalog depth Phases 28–32 (families A–E)

**Date:** 2026-12-05  
**Status:** ready for user review (self-review passed: no TBDs; fixture for A is required JSON policy; B–E sections are implementable without further research)  
**Repo:** fsociety / `mr-robot`  
**Approach:** new first-class catalogs `03q`–`03u` (progressive disclosure), one commit per family, no live third-party cloud/mobile/payment traffic (Phase 0 RoE unchanged).

## Goal

Deepen attack-surface coverage where the skill today only has thin rows:

| Phase | Family | Catalog | Replaces / extends |
|---|---|---|---|
| 28 | A — Cloud IAM & multi-cloud misconfig | `03q-cloud-iam.md` | thin Cloud/IaC row in `03g` |
| 29 | B — Payments & money flows | `03r-payments.md` | thin Payment functionality row in `03e` |
| 30 | C — Mobile / native | `03s-mobile-native.md` | new (recon trigger only today) |
| 31 | D — Multi-tenant SaaS isolation | `03t-multi-tenant.md` | new (BOLA fragments in `03b`/`03e`) |
| 32 | E — Messaging channels (email/SMS/OTP/webhooks) | `03u-messaging-channels.md` | Host/reset fragments in `03b` + webhook bits in `03e` |

Each phase: new catalog file + wiring (SKILL, recon, remediation, README count, packaging selftest list) + shrink the thin source row to a cross-link. **No new probe scripts** unless a family cannot be proven with source + bounded localhost curls (none planned for A; E may reuse `race-probe.sh` for OTP concurrency).

## Shared catalog contract (all five)

Every new `03*` file follows the existing Detect → Verify → Prove shape:

1. **When to load** — one-line Phase-1 trigger (deps, paths, config shapes).
2. **Detect** — greps, file globs, IaC keys, lockfile/deps.
3. **Verify** — source/config trace: attacker-reachable input → missing gate → sink.
4. **Prove** — harmless localhost / fixture / source-only evidence. Never real AWS/GCP/Azure API calls, never third-party SMS/email providers, never App Store binaries the user does not own.
5. **Impact / tags** — map to existing finding tags (`authz-bypass`, `data-exposure`, `ssrf`, `rce-chain`, plus family tags where useful: `cloud-iam`, `payment-tamper`, `tenant-isolation`, `otp-bypass`, `mobile-bridge`).
6. **Bounds** — request caps, marker-only payloads, coverage-gap honesty when tooling/capability is missing.
7. **Cross-links** — point to related catalogs; do not duplicate their recipes.

**Wiring checklist (every phase commit):**

- [ ] `references/03{q..u}-*.md` created
- [ ] `SKILL.md` Phase 1 selector sentence + Phase 4 catalog list + file-map row
- [ ] `references/01-recon.md` gateway/stack table row (or § for mobile/cloud)
- [ ] Thin row in old home (`03g` / `03e` / `03b`) replaced with pointer to new file
- [ ] `references/06-remediation.md` section for the family
- [ ] `README.md` coverage sentence / test-count bump (~190 → +~10 per phase)
- [ ] `scripts/selftest.sh` packaging gate file list includes the new `03*`
- [ ] `bash skills/mr-robot/scripts/selftest.sh --quick` passes

**Commit style:** `Phase N: <topic> — new 03x catalog (+ wiring)` matching Phases 23–27.

**Out of scope for this campaign:** romero handoff, CI selftest workflow, wordlist growth, new npm dependencies, live cloud probing, Appium/device farms.

---

## Phase 28 — A: Cloud IAM (`03q-cloud-iam.md`)

### Purpose

Turn Checkov/trivy IaC hits from “candidate” into agent-verifiable cloud-identity findings, and cover the privilege / public-data / metadata / OIDC-trust classes tools under-explain.

### Sections

1. **Inventory (Phase 1 feed)**  
   Detect: `*.tf` / `*.tf.json`, `template.yaml`/`cdk.json`/`pulumi.*`, `serverless.yml`, `infra/`, `*.iam.json`, providers `aws`/`google`/`azurerm`, GitHub Actions `aws-actions/configure-aws-credentials`, `google-github-actions/auth`, `azure/login`.

2. **Identity privilege (CWE-269/250)**  
   - `Action: "*"` / `NotAction` with broad Resource, `Resource: "*"` on sensitive services  
   - Admin-equivalent managed policies (`AdministratorAccess`, `Owner`, `roles/owner`) attached to app roles / CI principals  
   - Cross-account / federated trust without `ExternalId`, `sub`/`aud` conditions, or repo-scoped claims  
   - Verify in policy JSON/HCL; prove = quote the statement + who assumes it (role attachment). No live `sts:AssumeRole`.

3. **Public data plane (CWE-284/200)**  
   - S3/GCS/Azure Blob: `public-read`, `allUsers`/`allAuthenticatedUsers`, `AllowBlobPublicAccess`, missing Block Public Access  
   - Queues/topics with anonymous publish/subscribe  
   - Prove from IaC only (or localstack fixture if present in-repo); never `aws s3api get-bucket-acl` against real accounts.

4. **Metadata & SSRF chain (cross-link 03c)**  
   - IMDSv1 (`169.254.169.254` without hop limit / v2 required), GCP metadata, Azure IMDS  
   - App code that fetches user URLs **and** cloud role attached to the runtime → chain grade `ssrf` + `cloud-iam`  
   - Prove only against localhost metadata mock / fixture; otherwise record capability gap.

5. **Secrets in cloud config (CWE-798/522)**  
   - AKIA… / GCP SA JSON / Azure client secrets committed in `.tf`/`*.json`/Actions  
   - SSM/Secrets Manager refs that fall back to plaintext defaults  
   - Cross-link gitleaks / 03d; rotate guidance in remediation.

6. **CI OIDC federation gaps (CWE-284)**  
   - `token.actions.githubusercontent.com` trust with `repo:*` or missing `sub` path  
   - Long-lived access keys in Actions when OIDC is already configured  
   - Prove = quote trust policy + workflow `permissions`/`id-token: write` mismatch.

### 03g change

Replace the Cloud/IaC bullet with: “Cloud IAM / public buckets / OIDC trust → [03q](03q-cloud-iam.md) (checkov/trivy candidates still land in findings.json; verify high ones there).”

### Fixture

Add `assets/fixture/infra/iam-overbroad.json` (static IAM policy document, not live Terraform apply) with intentional `Action:"*"` / `Resource:"*"` so recon/catalog rehearsal has a concrete file:line. Document INTENTIONALLY VULNERABLE in the fixture README. Do not extend `app.py` for Phase 28. No selftest gate required beyond packaging file presence (policy is source-only).

### Remediation stub

Least privilege statements, Block Public Access, IMDSv2/required hop limit, OIDC `sub`/`aud` conditions, no long-lived keys in CI when OIDC available.

---

## Phase 29 — B: Payments (`03r-payments.md`)

### Purpose

Expand the one-paragraph Payment functionality row in `03e` into a full money-flow catalog.

### Sections

1. **Detect** — Stripe/PayPal/Braintree/Adyen/Razorpay SDKs, `/webhook` payment routes, `checkout`/`invoice`/`refund` handlers, amount/currency fields in schemas.  
2. **Client-trusted amounts** — body `amount`/`currency`/`price_id` trusted without server-side price lookup.  
3. **Webhook authenticity** — missing/skip signature verify, test-mode secrets in prod, replay without idempotency key / event-id store.  
4. **Idempotency & double-charge** — missing Idempotency-Key; race on confirm (cross-link `race-probe.sh`).  
5. **Refund / chargeback / credit** — refund > capture, negative quantities, currency confusion (cents vs units).  
6. **State-machine skips** — confirm without pay, ship before capture, reuse `payment_intent` success.  

Prove with localhost fixture/test-mode endpoints only; forge webhook bodies only against local handlers with known test secrets. `03e` payment bullet → pointer to `03r`.

---

## Phase 30 — C: Mobile / native (`03s-mobile-native.md`)

### Purpose

Cover local-build mobile/desktop-bridge surfaces under RoE (source + local debug builds the user owns).

### Sections

1. **Detect** — `android/`, `ios/`, `*.xcodeproj`, React Native / Flutter / Capacitor / Cordova, deep-link / App Link / Universal Link manifests, `WKWebView`/`WebView` bridges.  
2. **Deep link / intent hijack** — unverified App Links, exported activities, custom URL schemes without auth gate.  
3. **WebView bridge** — `addJavascriptInterface`, `messageHandlers`, file:// + JS enabled, navigation allowlist gaps.  
4. **Local storage secrets** — tokens in SharedPreferences/UserDefaults/AsyncStorage plaintext.  
5. **Certificate pinning posture** — pinning disabled in debug left on in release configs; cleartextTrafficPermitted.  
6. **IPC / debug ports** — exported ContentProviders, debuggable=`true` in release manifest.  

**Prove discipline:** static/manifest/source only by default; optional Frida/adb only if user confirms a **local emulator/device they own** and Phase 0. Never third-party app stores or other people’s binaries. No Appium dependency required.

---

## Phase 31 — D: Multi-tenant isolation (`03t-multi-tenant.md`)

### Purpose

Make org/workspace tenancy a first-class authz catalog (beyond generic BOLA).

### Sections

1. **Detect** — `tenant_id`/`org_id`/`workspace_id`/`account_id` columns, RLS policies, `SET app.tenant`, subdomain-per-tenant routing.  
2. **Cross-tenant object access** — swap org id in path/header/JWT while keeping session; horizontal BOLA across tenants.  
3. **Shared-resource leaks** — S3 prefixes, queues, caches, search indexes without tenant key; signed URLs missing tenant claim.  
4. **Org-switch / invite bugs** — stale JWT after switch, accept-invite token reuse, privilege from invited role.  
5. **Admin vs tenant-admin confusion** — platform admin routes reachable with tenant-admin token.  

Prove with two local fixture tenants / test accounts only (≤12 req). Cross-link `03b` BOLA; do not duplicate generic IDOR recipes — focus on **tenant boundary** failures.

---

## Phase 32 — E: Messaging channels (`03u-messaging-channels.md`)

### Purpose

Unify email/SMS/OTP/webhook delivery attacks scattered across `03b` (Host/reset) and `03e` (webhooks).

### Sections

1. **Detect** — SendGrid/SES/Twilio/Mailgun/Postmark, `otp`/`magic link`/`verify` routes, outbound webhook notifiers.  
2. **Reset / magic-link poisoning** — Host / X-Forwarded-Host (keep cross-link to existing `03b` recipe; deepen channel-specific verify).  
3. **OTP brute & fatigue** — digit length, no rate limit, no attempt lock, push/SMS bombing (bounded: ≤5 attempts then stop; never real SMS send).  
4. **Email/SMS content injection** — CRLF in headers, attacker-controlled body fields in templates.  
5. **Inbound webhook/channel auth** — Twilio/SendGrid signature skip (pair with `03r` for payment webhooks; here for messaging events).  
6. **Reply-to / secondary channel takeover** — change email without re-verify, SMS number swap without step-up.  

`03b` keeps auth gateway role; thin reset/OTP rows point here for channel depth.

---

## Success criteria

- Five commits (Phases 28–32), each self-contained and `--quick` selftest green.  
- Agents load only the new catalog when Phase 1 triggers fire.  
- No RoE expansion: no live cloud APIs, no third-party messaging, no foreign mobile binaries.  
- README/SKILL counts and labels stay consistent with prior phases.

## Implementation order

1. User approves this written spec.  
2. Write implementation plan (writing-plans skill) for Phase 28, execute, commit.  
3. Repeat plan-light execute+commit for 29–32 using this spec as the parent design (no re-brainstorm unless scope changes).
