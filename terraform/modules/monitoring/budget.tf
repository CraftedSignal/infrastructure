# gcp-infrastructure/terraform/modules/monitoring/budget.tf
# Budget alerts for cost monitoring and control

################################################################################
# COST ALERTS
################################################################################
#
# google_billing_budget with an all_updates_rule block is not usable through
# this provider right now: it always injects notificationsRule.schemaVersion
# ("1.0") regardless of what's configured, and the Cloud Billing Budgets API
# rejects that as an invalid argument — reproduced with a properly-permissioned
# Pub/Sub topic too (not just the topic-less form used here), and confirmed via
# raw curl by other reporters, so it's the API/provider combination at fault,
# not this config. Tracked upstream, unresolved as of this writing:
# https://github.com/hashicorp/terraform-provider-google/issues/24637
#
# Budgets work fine created directly in the Billing Console (proven — the
# org's existing "Monthly Budget - All Projects" budget was made this way).
# So: create "CraftedSignal ${environment} Budget" there instead —
#   - Scope: this project only
#   - Amount: monthly_budget_amount / budget_currency (see variables.tf)
#   - Thresholds: 50%, 80%, 100% current spend + 100% forecasted spend
#   - Notifications: the Monitoring channel(s) in notification_channels
# — and manage it by hand going forward. Revisit moving this back into
# Terraform once the upstream issue is fixed.
