output "state_audit_organization_sink_filter" {
  description = "Filter to use when creating the independently administered organization-level state audit sink."
  value       = local.terraform_state_org_sink_filter
}