# Phase 28 — Cloud IAM catalog (`03q`) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add first-class cloud IAM / multi-cloud misconfig catalog `03q-cloud-iam.md` and wire it through SKILL, recon, remediation, fixture, README, and selftest packaging.

**Architecture:** New progressive-disclosure catalog following `03p` Detect→Verify→Prove shape. Source/IaC-only proofs (no live cloud APIs). Thin `03g` Cloud/IaC bullet becomes a cross-link. Fixture adds a static overbroad IAM JSON for rehearsal.

**Tech Stack:** Markdown catalogs, bash selftest packaging gate, existing fixture layout (no new runtime deps).

## Global Constraints

- Phase 0 RoE unchanged: no live AWS/GCP/Azure API calls; prove from IaC/source or localhost metadata mock only.
- Catalog naming: `03q-cloud-iam.md` (next after `03p`).
- Description frontmatter in SKILL.md must stay ≤1024 characters (do not expand description for this phase).
- Selftest `--quick` must pass after wiring.
- Commit message style: `Phase 28: cloud IAM catalog (03q) — …`

## File map

| File | Role |
|---|---|
| `skills/mr-robot/references/03q-cloud-iam.md` | New catalog (create) |
| `skills/mr-robot/references/03g-config-crypto-misc.md` | Replace Cloud/IaC bullet with pointer |
| `skills/mr-robot/references/01-recon.md` | Add cloud IAM gateway/stack trigger → 03q |
| `skills/mr-robot/references/06-remediation.md` | Add Cloud IAM section; bump `03a`–`03p` → `03a`–`03q` |
| `skills/mr-robot/SKILL.md` | Phase 1 selector, Phase 4 list, file map |
| `skills/mr-robot/assets/fixture/infra/iam-overbroad.json` | Intentional overbroad policy |
| `skills/mr-robot/assets/fixture/README.md` | Document infra row |
| `skills/mr-robot/scripts/selftest.sh` | Packaging list includes 03q |
| `README.md` | ~190→~200; mention cloud IAM in coverage sentence |
| `skills/mr-robot/references/05-attack-playbook.md` | `03a–03p` → `03a–03q` if present |

---

### Task 1: Create `03q-cloud-iam.md`

**Files:**
- Create: `skills/mr-robot/references/03q-cloud-iam.md`

**Interfaces:**
- Produces: catalog sections Inventory, Identity privilege, Public data plane, Metadata & SSRF chain, Secrets in cloud config, CI OIDC federation, Probe discipline, Chaining, References

- [ ] **Step 1: Write the catalog file** with all six attack sections from the approved spec (`docs/superpowers/specs/2026-12-05-catalog-depth-a-e-design.md` Phase 28). Match tone/structure of `03p-grpc-sse.md` (Detect/Verify/Prove bullets, bounds, cross-links to 03c/03d/03g). Include explicit "never call live cloud APIs" prove discipline.

- [ ] **Step 2: Sanity-check length** — file should be ~150–220 lines; every section has Detect + Verify + Prove or Impact.

---

### Task 2: Fixture overbroad IAM policy

**Files:**
- Create: `skills/mr-robot/assets/fixture/infra/iam-overbroad.json`
- Modify: `skills/mr-robot/assets/fixture/README.md`

- [ ] **Step 1: Create JSON** — IAM policy document with `Effect: Allow`, `Action: "*"`, `Resource: "*"`, Principal a role named `mr-robot-fixture-app`. Comment via `_comment` key that it is INTENTIONALLY VULNERABLE.

- [ ] **Step 2: README table row** — `| Overbroad IAM (03q rehearsal) | infra/iam-overbroad.json |`

---

### Task 3: Wiring (03g, recon, remediation, SKILL, README, selftest, playbook)

**Files:**
- Modify: `03g`, `01-recon.md`, `06-remediation.md`, `SKILL.md`, `README.md`, `selftest.sh`, `05-attack-playbook.md`

- [ ] **Step 1: 03g** — replace Cloud/IaC bullet with pointer to 03q (keep containers/runtime sockets in 03g).
- [ ] **Step 2: 01-recon** — add table row: Cloud IAM / IaC providers → 03q.
- [ ] **Step 3: 06-remediation** — new `## Cloud IAM (03q)` section; update header range to `03a`–`03q`.
- [ ] **Step 4: SKILL.md** — Phase 1 sentence add cloud IaC → 03q; Phase 4 list add 03q; file map row.
- [ ] **Step 5: README** — ~190 → ~200; add cloud IAM to coverage sentence.
- [ ] **Step 6: selftest.sh** — add `references/03q-cloud-iam.md` to packaging file list.
- [ ] **Step 7: 05-attack-playbook** — widen `03a–03p` to `03a–03q` where it refers to full catalog set.

---

### Task 4: Verify + commit

- [ ] **Step 1: Run** `bash skills/mr-robot/scripts/selftest.sh --quick`
- [ ] **Step 2: Expected** — all gates PASS (packaging includes 03q).
- [ ] **Step 3: Commit** Phase 28 with heredoc message covering catalog + fixture + wiring.

---

## Self-review (plan vs spec)

| Spec requirement | Task |
|---|---|
| Inventory / privilege / public / metadata / secrets / OIDC sections | Task 1 |
| 03g pointer | Task 3.1 |
| Fixture `iam-overbroad.json` + README | Task 2 |
| SKILL / recon / remediation / README / selftest | Task 3 |
| No live cloud APIs | Task 1 prove discipline + Global Constraints |
| `--quick` selftest | Task 4 |

No placeholders remaining. B–E are **not** in this plan — execute from parent spec after Phase 28 commits (plan-light per design §Implementation order).
