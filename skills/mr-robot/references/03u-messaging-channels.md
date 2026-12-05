# 03u — Messaging channels: email / SMS / OTP / webhooks (CWE-640/287/74/770 · WSTG-ATHN · A07:2025)

Auth and notify flows leave the HTTP app and come back through mailers, SMS,
push, and inbound webhooks. Host-header reset poisoning lived as a thin row in
03b; payment webhooks in 03r — this catalog is the **channel** depth. **Load when**
Phase 1 finds SendGrid/SES/Twilio/Mailgun/Postmark, `otp` / magic-link /
`/verify` routes, or outbound/inbound notify webhooks.

**Active:** localhost only; never send real SMS/email to third parties; never
bomb a real phone. OTP brute ≤5 attempts then stop.

## 0. Inventory (Phase 1 feed)

- **Detect (deps):** `twilio`, `sendgrid`, `@sendgrid/mail`, `mailgun`,
  `postmark`, `boto3` SES, `nodemailer`, `premailer`, Firebase/APNs push.
- **Detect (routes):** `/forgot`, `/reset`, `/magic-link`, `/verify`,
  `/otp`, `/2fa`, `/webhook/twilio`, `/inbound`, notify workers.
- **Detect (templates):** email/SMS templates with user-controlled fields;
  `Host` / `X-Forwarded-Host` used to build links.
- **Output:** each channel (email link, SMS OTP, push approve, inbound
  webhook) → apply §§1–6.

## 1. Reset / magic-link poisoning (CWE-640/601)

- **Detect:** reset/verify links built from `request.Host` /
  `X-Forwarded-Host` / `Origin` without an allowlist; open redirect into the
  token landing page.
- **Verify:** poisoned Host makes the emailed/queued link point at an
  attacker-controlled host while the token stays valid on the real app (or
  the app accepts the token on the attacker host via shared cookie domain).
- **Prove (localhost):**
  ```
  curl -s -D- -H 'Host: mr-robot-poc.localhost' \
    http://127.0.0.1:PORT/forgot -X POST -d 'email=test@test'
  ```
  Read the queued/logged link (fixture mail catcher or server log) — if it
  contains `mr-robot-poc.localhost` and a real token, confirmed. Cross-link
  the Host row in [03b](03b-auth-gateway.md); deepen **channel** evidence here
  (link in the message, not just the response).
- **Impact:** account takeover via inbox click → `auth-bypass` / critical.

## 2. OTP brute, replay & fatigue (CWE-287/307/770)

- **Detect:** short numeric OTP (4–6 digits) without attempt lock; no
  per-account / per-IP rate limit; OTP reusable until expiry; push/SMS
  "approve login" without number-matching / rate caps (MFA fatigue —
  cross-link [03b](03b-auth-gateway.md) passkey/MFA section).
- **Verify:** lockout and rate limit exist **server-side**; codes single-use.
- **Prove:** ≤5 wrong OTP attempts against a **local** fixture account — if
  still accepted on attempt 5+ without delay/lock, candidate for brute.
  **Stop** at 5. Never automate against real phones. Fatigue: one extra push
  trigger beyond policy is enough to note; do not spam.
- **Impact:** OTP guess / push accept → `auth-bypass` / `otp-bypass`.

## 3. Email / SMS content injection (CWE-74/93)

- **Detect:** user fields (`name`, `subject`, reply body) concatenated into
  raw SMTP headers or SMS without encoding; CRLF in `Display-Name` /
  subject; HTML email without sanitization (stored XSS when viewed —
  chain 03a).
- **Verify:** CRLF or HTML marker in a fixture send path appears in the
  captured message headers/body as attacker-controlled structure.
- **Prove:** local mail catcher / log only — inject `mr-robot-poc\r\nBcc:`.
  Tag `otp-bypass` only if it changes auth; else injection/`data-exposure`.
- **Impact:** header smuggle → BCC leak; HTML → XSS in webmail clients.

## 4. Inbound messaging webhook auth (CWE-345)

- **Detect:** Twilio/SendGrid/Mailgun inbound webhooks that skip signature
  verify; shared secret in query string logged; test callbacks enabled in
  prod.
- **Verify:** same fail-closed rule as [03r](03r-payments.md) §2 — verify
  **before** state change (mark verified, store SMS body, trigger workflow).
- **Prove:** POST forged inbound with bad signature → must reject; with
  fixture secret, replay same `MessageSid` — must not double-apply. ≤5 posts.
- **Impact:** forge "email verified" / inbound command → `authz-bypass` /
  business-logic.

## 5. Secondary channel takeover (CWE-178/287)

- **Detect:** change-email / change-phone without re-verify or step-up; add
  SMS MFA without confirming the number; remove email 2FA without password;
  account merge by unverified email claim.
- **Verify:** session alone can repoint the recovery channel to attacker
  control.
- **Prove:** one local change-email/phone to a marker address without
  confirming the old channel — if session continues and reset goes to the
  new address, confirmed. Tag `otp-bypass` / `account-takeover`.
- **Impact:** durable ATO via recovery channel swap.

## 6. Outbound notify SSRF & open relays (cross-link 03c)

- **Detect:** webhook notifiers that POST user-supplied URLs; email
  "send test" to arbitrary addresses without authz; SMS to attacker-chosen
  numbers from an authenticated low-priv role (toll fraud).
- **Verify:** low-priv user can force the server to send or fetch.
- **Prove:** localhost URL marker for notify hooks (03c bounds); do **not**
  send real SMS. Tag accordingly.
- **Impact:** SSRF / spam / toll fraud — grade by sink.

## Probe discipline

- No real SMS/email to third parties; use fixture catchers / logs.
- OTP ≤5 attempts then stop; no fatigue floods.
- Host-poison prove uses loopback Hostnames only (`*.localhost`).
- Payment webhooks stay in 03r; auth/MFA ceremony detail stays in 03b —
  this file owns **delivery channel** failures.

## Chaining ideas (Phase 4/5)

Host-poisoned reset (§1) + cookie Domain too broad (03b) → ATO · OTP no
lockout (§2) + account enumeration (03b) → targeted guess · inbound webhook
forge (§4) + tenant header (03t) → verify email on foreign org · channel swap
(§5) + payment refund to new email (03r) → cash-out.

## References

- OWASP ASVS email verification / recovery; WSTG password-reset tests
- Twilio request validation; SendGrid signed event webhooks
- Related: [03b](03b-auth-gateway.md) auth/MFA · [03r](03r-payments.md) money
  webhooks · [03c](03c-ssrf-access-file.md) notify SSRF ·
  [03t](03t-multi-tenant.md) cross-tenant verify ·
  [06-remediation.md](06-remediation.md) § Messaging channels
