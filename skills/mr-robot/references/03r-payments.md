# 03r — Payments & money flows (CWE-639/345/837/841 · WSTG-BUSL-10 · A06:2025 · API6)

Money is a state machine with a hostile client. Scanners rarely model
checkout → capture → webhook → refund; this catalog does. **Load when** Phase 1
finds Stripe/PayPal/Braintree/Adyen/Razorpay (or similar) SDKs, `/checkout` /
`/webhook` payment routes, `payment_intent` / `invoice` / `refund` handlers, or
amount/currency fields in request schemas.

**Active-phase file** for live probes: localhost + user confirmation. Forge
webhook bodies only against **local** handlers with known test/fixture secrets —
never a production processor endpoint.

Cross-link: general workflow/race rows stay in [03e](03e-business-logic.md);
BOLA on order objects stays in [03b](03b-auth-gateway.md). This file is the
*money* depth.

## 0. Inventory (Phase 1 feed)

- **Detect (deps):** `stripe`, `@stripe/stripe-js`, `paypal`, `braintree`,
  `adyen`, `razorpay`, `square`, `paddle`, `shopify` payment libs; env keys
  `STRIPE_SECRET`, `PAYPAL_WEBHOOK_ID`, `WEBHOOK_SECRET`.
- **Detect (routes):** `/webhook`, `/stripe/webhook`, `/paypal/ipn`,
  `/checkout`, `/pay`, `/capture`, `/refund`, `/billing`, GraphQL
  `createPayment` / `confirmOrder`.
- **Detect (fields):** `amount`, `currency`, `price_id` / `priceId`,
  `unit_amount`, `quantity`, `coupon`, `discount`, client-supplied `total`.
- **Output:** map each money flow (subscribe, one-shot, tip, refund) as
  intended steps — §1–6 break those steps.

## 1. Client-trusted amounts & currency (CWE-839/841)

- **Detect:** handlers that take `amount` / `currency` / `price` from the
  request body or query and pass them to the processor **without** a
  server-side price lookup (DB/`Price` object / catalog id).
- **Verify:** source → charge call: if the charged cents equal the client
  field, the gate is missing. `price_id` alone is fine *only if* the server
  loads the canonical amount from the provider/catalog.
- **Prove (≤6 req, localhost):** create/confirm with `amount=1` (or `0` /
  negative) vs the UI price; or `currency=JPY` when the SKU is `USD` (cents vs
  units confusion). Marker order id only — no real card PANs.
- **Impact:** underpay / free purchase → `payment-tamper` (high/critical by
  value). Fix: server derives amount from SKU; client may send `price_id` only.

## 2. Webhook authenticity & replay (CWE-345/294)

- **Detect:** webhook routes that parse JSON and update order state
  **without** `constructEvent` / HMAC / cert verify; `STRIPE_WEBHOOK_SECRET`
  unused; test-mode secrets referenced in prod config; no store of
  `event.id` / `Message-Id` for idempotency.
- **Verify:** read the handler — signature verify must run **before** any
  state change, fail-closed (03g A10). Missing verify = forge
  `payment_succeeded` locally.
- **Prove (localhost only):** POST a fixture body with a bad signature → must
  401/400; with a known test secret, replay the **same** `event.id` twice —
  second must not re-credit. ≤5 posts. Tag `payment-tamper` /
  `authn-bypass` on the channel.
- **Impact:** attacker credits their account without paying; or double-credits
  on replay. Cross-link messaging webhooks in [03u](03u-messaging-channels.md)
  when the event is email/SMS, not money.

## 3. Idempotency & double-charge (CWE-837 · race)

- **Detect:** capture/confirm endpoints without `Idempotency-Key` (or provider
  equivalent) enforced server-side; check-then-charge without a DB unique
  constraint on `payment_intent` / order id.
- **Verify:** two concurrent confirms can both succeed (inventory/money).
- **Prove:** `scripts/race-probe.sh` against the local confirm URL (≤20 burst,
  Phase 0). Extra success = confirmed. Also one sequential replay of the same
  idempotency key — second must no-op.
- **Impact:** double-charge customer or double-fulfill → high. Fix: provider
  idempotency + unique constraints (06).

## 4. Refund / credit / chargeback logic (CWE-840)

- **Detect:** refund endpoints taking client `amount`; refund > captured;
  negative quantity that credits; partial refund that does not decrement
  entitlement; admin refund callable as tenant user (→ 03b BFLA).
- **Verify:** invariants: `sum(refunds) ≤ capture`, currency matches, status
  machine forbids refund-from-`requires_payment`.
- **Prove (≤6 req):** refund `amount` above capture; refund twice for full
  amount; negative line item. Marker orders only.
- **Impact:** cash-out / balance inflation → `payment-tamper` critical when
  real value moves.

## 5. State-machine skips (CWE-841 · WSTG-BUSL-06)

- **Detect:** `/order/confirm` or ship/fulfill callable without a successful
  capture; reuse of a spent `payment_intent` / PayPal token; UI-only disable of
  "Pay" while API accepts `status=paid` from the client.
- **Verify:** call the final step with no prior pay (or with a canceled
  intent). Intended sequence from §0 vs actual accepted sequence.
- **Prove:** one skip path with a marker order — record request sequence in
  the notebook. Tag `payment-tamper` / business-logic.
- **Impact:** goods/access without payment — classic NO-GO when confirmed.

## 6. Unsafe consumption of processor payloads (API10)

- **Detect:** trusting webhook/`expand` objects for **authorization** (e.g.
  email or `client_reference_id` from the event used as login); unsigned
  redirect return URLs that set `paid=true`.
- **Verify:** the only trust root must be the verified webhook signature +
  server-side order id binding — not query params on the thank-you page.
- **Prove:** hit the success return URL with `?session_id=` / `?paid=1`
  without a matching verified event — must not grant entitlement.
- **Impact:** authz via payment channel → chain `payment-tamper` +
  `authz-bypass`.

## Probe discipline

- Localhost / fixture / processor **test mode** only; never live charges on
  real cards or production webhook endpoints.
- ≤6 requests per section unless using `race-probe.sh` (its own cap).
- Marker order ids (`mr-robot-poc-*`); no PAN/CVV storage in the report —
  redact if a fixture echoes them.
- Signature-skip findings need the handler file:line; amount findings need
  the request/response pair that underpaid.

## Chaining ideas (Phase 4/5)

Client amount (§1) + coupon race (03e) → free SKU at scale · webhook forge
(§2) + missing tenant check (03t) → credit another org · success-URL trust
(§6) + session fixation (03b) → account upgrade without pay · refund >
capture (§4) + IDOR on refund id (03b) → drain.

## References

- Stripe: webhook signatures, idempotency keys, `constructEvent` fail-closed
- PayPal: IPN/webhook verification, intent capture rules
- OWASP: WSTG-BUSL-10, API6 Business flows, API10 Unsafe consumption
- Related: [03e](03e-business-logic.md) races/workflows · [03b](03b-auth-gateway.md)
  BOLA/BFLA · [03u](03u-messaging-channels.md) non-money webhooks ·
  [06-remediation.md](06-remediation.md) § Payments
