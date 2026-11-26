# Pricing and Billing Architecture

## Proposed pricing hypotheses
| Plan | Indicative price | Proposed fit |
|---|---:|---|
| Starter | Free | Evaluation / very small organisation |
| Professional | KSh 1,000 per month | Small team |
| Business | KSh 3,500 per month | Growing organisation |
| Enterprise | Quoted | Larger organisation / integrations |

Prices and limits must be validated. The current app displays plans and records plan requests; it does not take payments.

## Billing architecture to implement
1. Organisation selects a plan.
2. Backend creates a checkout session with a payment provider.
3. Provider-hosted checkout collects payment details; NEXORA never stores card data.
4. Provider sends a signed webhook to NEXORA.
5. Backend verifies webhook signature and idempotency key.
6. Subscription status and billing period are updated in the database.
7. Failed, cancelled, refunded and renewed events are reconciled.
8. Customer receives invoice/receipt from the provider or compliant invoicing service.

## Kenya and international options
Evaluate a Kenyan mobile-money/card payment aggregator and an international card subscription provider based on merchant eligibility, fees, settlement, recurring billing, tax support and webhook reliability. Do not paste merchant secrets into source code or GitHub. Credentials must be held in a secret manager/environment variables.

## Required billing data model (future migration)
- subscriptions: organisation_id, provider, provider_customer_id, provider_subscription_id, plan, status, current_period_start, current_period_end, cancel_at_period_end
- invoices: organisation_id, provider_invoice_id, amount, currency, status, issued_at, paid_at
- webhook_events: provider, provider_event_id (unique), event_type, processed_at, payload_hash
