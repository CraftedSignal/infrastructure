# Restrict runtime resource-service access, not only API enablement. Only
# services supported by gcp.restrictServiceUsage belong here: core IAM,
# Logging, Monitoring, Service Usage and Resource Manager are excluded by Google.
# Adding an enabled API does not automatically approve it for resource usage.
variable "enforce_resource_service_allowlists" {
  description = "Enforce project-specific resource-service allowlists; review policy-denied audit logs before changing the approved service sets."
  type        = bool
  default     = true
}

locals {
  approved_prod_resource_services = toset([
    "accessapproval.googleapis.com",        # Supported Google personnel access approvals
    "aiplatform.googleapis.com",            # Threat Bot EU Vertex inference and batch jobs
    "artifactregistry.googleapis.com",      # Images / Binary Authorization verification
    "binaryauthorization.googleapis.com",   # GKE admission and image attestations
    "cloudkms.googleapis.com",              # Envelope encryption and attestations
    "cloudscheduler.googleapis.com",        # Scheduled feed / operations jobs
    "cloudtrace.googleapis.com",            # Application OpenTelemetry traces
    "compute.googleapis.com",               # GKE, private networking and HTTP(S) edges
    "confidentialcomputing.googleapis.com", # Key-broker attestation verification
    "container.googleapis.com",             # GKE Autopilot
    "containeranalysis.googleapis.com",     # Image attestation occurrences
    "containerfilesystem.googleapis.com",   # GKE image streaming dependency
    "dataplex.googleapis.com",              # Automatically provisioned service catalog entries
    "dns.googleapis.com",                   # Application and service DNS
    "firebaserules.googleapis.com",         # Firestore service dependency
    "firestore.googleapis.com",             # Feed subscription store
    "generativelanguage.googleapis.com",    # Retained generative-language API allowance
    "iap.googleapis.com",                   # Operator / application access controls
    "networkconnectivity.googleapis.com",   # Managed GKE networking dependency
    "oslogin.googleapis.com",               # Organization-mandated OS Login
    "pubsub.googleapis.com",                # Secret rotation and GKE notifications
    "recaptchaenterprise.googleapis.com",   # Public feed subscription abuse protection
    "recommender.googleapis.com",           # Existing GKE / project operations recommendations
    "run.googleapis.com",                   # Reporting, notifier and jobs
    "secretmanager.googleapis.com",         # Runtime secrets
    "sqladmin.googleapis.com",              # Private PostgreSQL and IAM auth
    "storage.googleapis.com",               # Audit / batch / incident buckets
  ])

  approved_shared_resource_services = toset([
    "artifactregistry.googleapis.com",     # Application and reporting images
    "bigquery.googleapis.com",             # EU billing export dataset and cost view
    "bigqueryconnection.googleapis.com",   # BigQuery service dependency
    "bigquerydatapolicy.googleapis.com",   # BigQuery service dependency
    "bigquerydatatransfer.googleapis.com", # Billing export integration
    "bigquerymigration.googleapis.com",    # BigQuery service dependency
    "bigqueryreservation.googleapis.com",  # BigQuery service dependency
    "bigquerystorage.googleapis.com",      # Billing query read path
    "cloudtrace.googleapis.com",           # Existing project operations telemetry
    "containeranalysis.googleapis.com",    # Image metadata / scanning
    "containerfilesystem.googleapis.com",  # Production GKE image streaming from shared Artifact Registry
    "dataplex.googleapis.com",             # BigQuery catalog integration
    "datastore.googleapis.com",            # Existing service dependency
    "pubsub.googleapis.com",               # Existing image / operations integrations
    "storage.googleapis.com",              # Terraform state and audit logs
  ])

  project_approved_resource_services = {
    (var.prod_project_id) = local.approved_prod_resource_services
    (var.project_id)      = local.approved_shared_resource_services
  }
}

# Only the two managed projects are restricted: the organization also contains
# other projects whose API usage must be reviewed before any org-wide allowlist.
# The enforced shared allowlist excludes general Compute/Run/Vertex workloads,
# but permits containerfilesystem for production GKE image streaming. Production
# excludes BigQuery. Core services excluded by Google stay available.
# Revisit these child replacements if an org-level service policy is introduced.
resource "google_org_policy_policy" "project_approved_resource_services" {
  for_each = local.project_approved_resource_services

  name   = "projects/${each.key}/policies/gcp.restrictServiceUsage"
  parent = "projects/${each.key}"

  spec {
    inherit_from_parent = false
    rules {
      values {
        allowed_values = var.enforce_resource_service_allowlists ? sort(tolist(each.value)) : null
        denied_values = var.enforce_resource_service_allowlists ? null : [
          "cloudbuild.googleapis.com",
          "cloudfunctions.googleapis.com",
          "clouddeploy.googleapis.com",
        ]
      }
    }
  }

  # Mirror the enforced allowlist in dry-run so policy changes can be compared
  # against the active restriction before modifying the approved service set.
  dry_run_spec {
    inherit_from_parent = false
    rules {
      values {
        allowed_values = sort(tolist(each.value))
      }
    }
  }

  depends_on = [google_project.prod, google_project_service.orgpolicy]
}
