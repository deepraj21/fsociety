# 03q — Cloud IAM & multi-cloud misconfig (CWE-269/284/200/798 · A01/A02/A04:2025)

Checkov/trivy flag IaC *candidates* — this catalog turns the high ones into
agent-verified findings: who can assume what, what is public, and which
runtime role chains into SSRF/metadata. **Source/IaC only by default.**

**Load when** Phase 1 finds Terraform/CFN/Pulumi/CDK, `serverless.yml`, IAM
policy JSON, cloud provider blocks (`aws`/`google`/`azurerm`), or CI cloud
OIDC login actions.

**RoE:** never call live AWS/GCP/Azure APIs, never probe real buckets/roles in
someone else's account. Prove from policy/HCL/workflow text (or a localhost
metadata mock / localstack the user owns). Live cloud without a local mock =
coverage gap, not a skip-and-claim.

## 0. Inventory (Phase 1 feed)

- **Detect (files):** `*.tf` / `*.tf.json`, `template.yaml` / `*.template`,
  `cdk.json` / `cdk.out/`, `Pulumi.yaml` / `pulumi.*`, `serverless.yml`,
  `infra/`, `deploy/`, `*.iam.json` / `*-policy.json`,
  `.github/workflows/*` with `configure-aws-credentials` /
  `google-github-actions/auth` / `azure/login`.
- **Detect (providers & principals):** provider blocks `aws`/`google`/
  `azurerm`; IAM roles/users/service accounts attached to compute, Lambda,
  Cloud Run, AKS/EKS/GKE node pools, GitHub OIDC subjects.
- **Output:** list every human + machine principal and the policies attached —
  this inventory is the attack surface for §§1–5. Feed unresolved
  `Resource:"*"` hits into verification order (highest first).

## 1. Identity privilege (CWE-269/250)

- **Detect:** `Action: "*"`, `NotAction` with a short deny-list, `Resource: "*"`,
  managed policies `AdministratorAccess` / `Owner` / `roles/owner` /
  `roles/editor` on app or CI principals; custom policies that combine
  `iam:PassRole` + `ec2:RunInstances` / `lambda:CreateFunction` (create-as-admin);
  GCP `roles/iam.securityAdmin` on deploy SAs.
- **Verify:** open the policy document + the attachment (role ↔ instance profile
  / SA / workflow). Confirm the principal is reachable from the product's
  runtime or CI — a break-glass human admin role alone is lower priority than
  an app task role with `*`.
- **Prove (source-only):** quote the statement block and the attachment
  (file:line). No `sts:AssumeRole` against a real account. Tag `cloud-iam` +
  severity by blast radius (account-admin → critical; single-bucket write →
  high/medium).
- **Impact:** attacker who compromises the app/CI inherits admin-equivalent
  cloud power — chains with any RCE/SSRF into full account takeover.

## 2. Public data plane (CWE-284/200)

- **Detect:** S3 `acl = "public-read"` / `public-read-write`, missing
  `block_public_acls` / account BPA, GCS `allUsers` / `allAuthenticatedUsers`
  bindings, Azure `AllowBlobPublicAccess = true` + container `blob`/`container`
  public access; SQS/SNS/PubSub/Service Bus policies with `Principal: "*"`
  Publish/Subscribe; public RDS/Cloud SQL with `0.0.0.0/0` (cross-check 03g
  SG row — grade the *data* exposure here).
- **Verify:** the resource holds product data or auth material (sessions,
  exports, backups), not a deliberate public CDN asset with no secrets.
- **Prove:** IaC quote only — never `aws s3api get-bucket-acl` / `gsutil iam get`
  against production. Localstack/minio in-repo may be used if the user boots it
  locally and confirms ownership.
- **Impact:** unauthenticated read/write of tenant data → `data-exposure` /
  `cloud-iam`; writeable public bucket → stored XSS / supply-chain plant
  (chain 03a/03d).

## 3. Metadata & SSRF chain (cross-link 03c)

- **Detect (runtime posture):** IMDSv1 still allowed (`http_put_response_hop_limit`
  default / no `http_tokens = "required"`), GCP metadata server reachable from
  workloads without `DISABLE_LEGACY`, Azure IMDS without MSI constraints;
  instance/task roles with broad policies (§1).
- **Detect (app):** user-influenced URL fetch (03c) **and** a cloud role on the
  same runtime — the classic metadata steal chain.
- **Verify:** source path from request → fetch sink, plus the role attachment
  in IaC. Both sides required before calling it a chain.
- **Prove:** only against a **localhost metadata mock** or fixture that returns
  a marker (`mr-robot-poc`) — never `169.254.169.254` on a real cloud host you
  do not own. Without a mock: record `metadata-chain: not testable locally —
  IaC rows only` in the coverage ledger.
- **Impact:** SSRF → cloud creds → §1 privilege = `ssrf` + `cloud-iam` +
  often `rce-chain` / account takeover. Grade the chain, not the hop alone.

## 4. Secrets in cloud config (CWE-798/522)

- **Detect:** AKIA… / `ASIA…` patterns, GCP SA JSON (`"type": "service_account"`),
  Azure `client_secret` / publish profiles committed under `infra/` or
  workflows; Terraform `default` on `sensitive` variables that embed keys;
  SSM/Secrets Manager data sources with plaintext `default = "…"` fallbacks;
  `AWS_ACCESS_KEY_ID` in `.env.example` that prod still reads.
- **Verify:** gitleaks/trivy already candidate them — confirm they are not
  placeholders (`CHANGEME`, `example`) and that something in deploy still
  references them.
- **Prove:** file:line quote; do **not** use the key. Cross-link 03d / gitleaks.
  Tag `cloud-iam` + `credential-exposure`.
- **Impact:** committed cloud key = persistent account access independent of
  app bugs — rotate + move to OIDC/secret manager (06).

## 5. CI OIDC federation gaps (CWE-284)

- **Detect:** GitHub/GitLab OIDC trust policies (`token.actions.githubusercontent.com`,
  `aud`/`sub` conditions); workflows with `id-token: write` + cloud login
  actions; long-lived access keys in Actions/Org secrets **while** OIDC is
  configured; trust `sub` like `repo:ORG/*` or missing `sub` entirely;
  `claim_keys` / attribute mappings that ignore environment or ref.
- **Verify:** compare workflow `permissions` + `refs` filters to the cloud
  trust policy — a push-to-any-branch workflow that can assume prod = the gap.
- **Prove:** quote trust policy condition block + workflow job that assumes
  the role (file:line). No live `AssumeRoleWithWebIdentity`.
- **Impact:** fork PR / branch push → cloud admin; or stolen long-lived CI key
  → same. Tag `cloud-iam` / `authz-bypass` (CI boundary).

## Probe discipline

- **Passive-first:** 100% of §§1–2,4–5 are readable from the repo. §3 needs a
  local mock for a live prove; otherwise IaC-only rows.
- **Never:** real `aws`/`gcloud`/`az` against non-local endpoints; bucket
  enumeration; creating/deleting cloud resources; using found keys.
- **Bounds:** no network required for the catalog itself. If a local mock is
  used: ≤5 requests, marker values only, tear down after.
- **Candidates vs confirmed:** scanner hit without attachment/principal trace
  stays `candidate`. Confirmed = policy statement + who can use it, quoted.

## Chaining ideas (Phase 4/5)

Overbroad task role (§1) + SSRF (03c) → metadata creds → data-plane read
(§2) · public writeable bucket (§2) + XSS upload (03a) → stored malware on
trusted domain · committed AKIA (§4) + CI OIDC `repo:*` (§5) → two independent
paths to the same account · dangling DNS (01) to abandoned cloud endpoint +
§2 public misconfig → takeover content on corporate name.

## References

- AWS: IAM Access Analyzer, S3 Block Public Access, IMDSv2 (`HttpTokens=required`),
  GitHub Actions OIDC → IAM trust `sub`/`aud` conditions
- GCP: Principle of least privilege, `allUsers` bucket IAM, metadata concealment
- Azure: Blob anonymous access controls, Managed Identity over secrets
- Related: [03c](03c-ssrf-access-file.md) SSRF · [03d](03d-supply-chain-backdoors.md)
  secrets · [03g](03g-config-crypto-misc.md) containers/runtime sockets ·
  [01-recon.md](01-recon.md) inventory · [06-remediation.md](06-remediation.md) § Cloud IAM
