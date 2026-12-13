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
thresholds and 100% forecast threshold. Its Pub/Sub messages go to the existing
production error-reporting ingestor's `/budget-alerts` endpoint. A dedicated
push identity authenticates with the configured HTTPS custom audience. The app
checks the exact push principal, subscription, billing account and existing
budget UUID before sending an actual or forecast alert to Slack. Subscription
retries and seven-day retention handle transient failures. In-memory successful
message suppression is bounded; Pub/Sub remains at least once across instances
and restarts.

Deploy the handler image and production topic, authenticated subscription and
scoped bindings through the existing independent saved-plan gate. Set the
production deployment's `BILLING_BUDGET_ID` repository variable to the existing
budget UUID; `TF_VAR_BILLING_ACCOUNT` supplies the existing account allowlist.
Verify route configuration and authenticated handler readiness before disabling
budget IAM-recipient emails. The shared Terraform runner has billing metadata
read access, not budget-write authority: use the already authorized billing
operator for the narrow notification-rule update after the adapter is ready,
then require a fresh saved Terraform plan to confirm desired-state consistency.
Do not widen billing IAM or use a blanket Terraform apply.

Native budget threshold fields require an email notification option, so retain
the established real Billing Alerts Email channel reference with the channel
itself disabled. An empty channel list with default recipients disabled and
native thresholds is known to fail API validation. Do not use fake recipients
or remove native forecast rules. The Monitoring API documents `enabled=false`
as disabling forwarding; Billing-specific future email suppression still needs
observation of real budget events. Configuration verification is not empirical
proof of future delivery or suppression. No budget amount, spending cap, billing
payment setting or threshold should change during this cutover.
