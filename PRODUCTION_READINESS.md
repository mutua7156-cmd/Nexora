# Production Readiness and Security Checklist

The current build is a pre-launch MVP. Complete and independently verify each item before production use.

## Identity and access
- [ ] Email verification and secure password reset.
- [ ] MFA for owners/admins.
- [ ] Team invitations and least-privilege role permissions.
- [ ] Rate limiting and brute-force protection on login and registration.
- [ ] CSRF protection for all cookie-authenticated state-changing browser forms.
- [ ] Session rotation after login and logout; secure cookie settings under HTTPS.
- [ ] Security review of tenant isolation on every data access path.

## Data protection
- [ ] Privacy impact assessment and data inventory.
- [ ] Jurisdiction-specific privacy notice and lawful processing basis.
- [ ] Data-processing agreements with hosting, email and payment providers.
- [ ] Retention, deletion, export and correction workflows.
- [ ] Encryption in transit and at rest; managed secret storage.
- [ ] Automated encrypted backups and tested restore procedure.
- [ ] Audit log access controls, retention and tamper-resistance.

## Reliability and operations
- [ ] Managed PostgreSQL, connection pooling and migrations.
- [ ] Health checks, monitoring, error tracking and alerting.
- [ ] Infrastructure firewall, HTTPS reverse proxy and security headers.
- [ ] Dependency scanning, patch process and vulnerability assessment.
- [ ] Load testing, disaster recovery plan and incident response plan.
- [ ] Staging environment and automated regression tests.

## Billing and legal
- [ ] Register the operating legal entity and business contact details.
- [ ] Confirm tax, invoicing and consumer/subscription requirements.
- [ ] Open and verify payment merchant account(s).
- [ ] Implement hosted checkout, signed webhooks, idempotency and reconciliation.
- [ ] Test failed payments, refunds, cancellations and renewals.
- [ ] Publish reviewed terms, privacy notice, refund policy and support SLA.

## Model governance
- [ ] Document model definitions, assumptions and intended use.
- [ ] Validate against suitable historical data.
- [ ] Back-test and monitor drift and error rates.
- [ ] Document uncertainty and limitations.
- [ ] Human review for consequential decisions.
- [ ] Do not use screening scores as actuarial probabilities without calibration.
