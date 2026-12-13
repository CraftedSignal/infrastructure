# GCP alert delivery through Slack

Production and shared Monitoring policies use native Slack channels to the existing
`#alerts-prod` destination. Shared incidents retain their originating project and
policy names. The three former email channels remain present with `enabled=false`;
no alert conditions, severities, time windows or thresholds are disabled.

## Shared native channel ownership

The shared native channel is authenticated outside Terraform. Terraform selects
exactly one channel by project, display name `Slack shared alerts (#alerts-prod)`,
Slack type and `alerts-prod` destination, then rejects a disabled channel.

The Google provider currently sends an entire Slack labels map on updates.
The Monitoring API rejects omitted and API-obscured authentication tokens in that
map. Treating an imported resource as credential-free would therefore produce
unreliable updates. Policy routing is managed by Terraform; channel credentials
are not read by the shared Terraform controller or saved in its state/plan.

If the native channel must be recreated, an already authorized operator must
privately read the existing production `slack-webhook-token` secret version used
by the working production Slack channel, create a native Slack channel to
`alerts-prod`, and verify its type, destination and enabled status before
repointing policies. Do not copy the token into Terraform, logs or saved JSON.
Do not replace it with a raw Slack incoming webhook: Monitoring webhook payloads
are not Slack message payloads. No test Slack messages are required for config
verification; observe the next real incident for delivery evidence.

## Budget forwarding and rollout

The existing monthly EUR 200 budget keeps its 50%, 80% and 100% current-spend
thresholds and 100% forecast threshold. The prepared Pub/Sub route forwards to
the existing production error-reporting ingestor's `/budget-alerts` endpoint. A dedicated
push identity authenticates with the configured HTTPS custom audience. The app
checks the exact push principal, subscription, billing account and existing
budget UUID before sending an actual or forecast alert to Slack. Subscription
retries and seven-day retention handle transient failures. In-memory successful
message suppression is bounded; Pub/Sub remains at least once across instances
and restarts.

The rollout uses two reviewed source phases. This first phase preserves the live
budget `notificationsRule` verbatim, including default IAM recipients, while
persisting Monitoring routing and deploying the handler, production topic,
authenticated subscription and topic/service-scoped bindings. The production
handler image is the immutable v0.2.0 release. Set the production deployment's
`BILLING_BUDGET_ID` repository variable to the existing budget UUID;
`TF_VAR_BILLING_ACCOUNT` supplies the existing account allowlist.

1. Run the canonical deployment workflow with `environment=prod`, `action=plan`
   and `deployment_scope=full` on the merged first-phase source. Review both full
   roots: shared must preserve the budget rule and neither root may delete,
   forget or replace managed resources. Production must show the exact handler
   digest, five allowlist values, stable custom audience, authenticated push
   route and narrowly scoped bindings.
2. Use the same canonical full-root apply workflow and its independent saved-plan
   approvals for shared and production. Shared runs before production. The
   existing notifier scope permits only that notifier's image and cannot deploy
   this budget route. Do not use targeted or manual Terraform applies.
3. Verify deployed image/configuration, enabled subscription, publisher and push
   identity scopes, and authenticated handler readiness without generating a
   synthetic paid event or Slack message. Check the actual serving revision:
   traffic must resolve to the new handler digest with all five allowlist envs,
   not a historical revision. A Ready service or updated template alone does not
   establish that the new handler receives traffic. Until then, default IAM budget
   emails remain enabled; the route is not yet attached to the budget.
4. After readiness, the already authorized billing operator performs a narrow
   `notificationsRule`-only update: add the production topic and schema `1.0`,
   disable default IAM/project-level recipients, and retain the established real
   disabled Billing Alerts Email reference. The shared Terraform runner has only
   billing metadata read access; do not widen billing IAM.
5. Merge the separate final source change recording that exact notification
   rule, then obtain fresh full-root plans. Require the budget to be a no-op and
   retain the independent saved-plan approvals for any apply. No budget amount,
   project filter or native threshold changes belong in either phase.

The disabled broken shared webhook was previously selected by a data lookup,
not managed as a resource in this source. Selecting the authenticated native
Slack channel does not delete or forget a managed notification channel.

Native budget threshold fields require an email notification option, so retain
the established real Billing Alerts Email channel reference with the channel
itself disabled. An empty channel list with default recipients disabled and
native thresholds is known to fail API validation. Do not use fake recipients
or remove native forecast rules. The Monitoring API documents `enabled=false`
as disabling forwarding; Billing-specific future email suppression still needs
observation of real budget events. Configuration verification is not empirical
proof of future delivery or suppression. No budget amount, spending cap, billing
payment setting or threshold should change during this cutover.
