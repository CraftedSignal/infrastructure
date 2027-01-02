variable "enforce_vpc_service_controls" {
  description = "Enforce the reviewed production/shared perimeter. False is an explicit recovery or observation stage; spec always retains the candidate boundary."
  type        = bool
  default     = true
}

resource "google_project_service" "access_context_manager" {
  project            = var.project_id
  service            = "accesscontextmanager.googleapis.com"
  disable_on_destroy = false
}

resource "google_access_context_manager_access_policy" "organization" {
  parent = "organizations/${var.org_id}"
  title  = "CraftedSignal Access Policy"
  scopes = []

  depends_on = [google_project_service.access_context_manager]

  lifecycle {
    prevent_destroy = true
  }
}

resource "google_access_context_manager_access_level" "prod_nat" {
  parent = "accessPolicies/${google_access_context_manager_access_policy.organization.name}"
  name   = "accessPolicies/${google_access_context_manager_access_policy.organization.name}/accessLevels/prod_nat"
  title  = "prod_nat"

  basic {
    conditions {
      ip_subnetworks = ["34.52.135.119/32"]
    }
  }
}

resource "google_access_context_manager_access_level" "operator" {
  parent = "accessPolicies/${google_access_context_manager_access_policy.organization.name}"
  name   = "accessPolicies/${google_access_context_manager_access_policy.organization.name}/accessLevels/operator"
  title  = "operator"

  basic {
    conditions {
      ip_subnetworks = var.operator_access_cidrs
    }
  }
}

locals {
  # The pinned provider's managed audit-metric path; sink/bucket rewrites and
  # deletion stay excluded, including when break-glass ingress is enabled.
  terraform_shared_logging_methods = [
    "ConfigServiceV2.GetBucket", "ConfigServiceV2.CreateBucketAsync", "ConfigServiceV2.GetSink",
    "ConfigServiceV2.ListBuckets", "ConfigServiceV2.ListSinks", "ConfigServiceV2.CreateSink",
    "MetricsServiceV2.ListLogMetrics", "MetricsServiceV2.CreateLogMetric", "MetricsServiceV2.GetLogMetric",
    "MetricsServiceV2.UpdateLogMetric",
    "Operations.GetOperation",
  ]

  vpcsc_wif_infra_principal    = "principal://iam.googleapis.com/${google_iam_workload_identity_pool.github.name}/subject/repo:CraftedSignal/infrastructure:ref:refs/heads/main"
  vpcsc_wif_platform_principal = "principal://iam.googleapis.com/${google_iam_workload_identity_pool.github.name}/subject/repo:CraftedSignal/platform:ref:refs/heads/main"
  vpcsc_infra_immutable_subjects = var.infrastructure_rebuild_cutover_enabled ? [
    "repo:CraftedSignal@217312886/infrastructure@1155322151:ref:refs/heads/main",
    "repo:CraftedSignal@217312886/infrastructure@1477651392:ref:refs/heads/main",
  ] : []

  # The perimeter holds both projects; every rule names the projects it opens.
  vpcsc_prod   = "projects/589210153874"
  vpcsc_shared = "projects/671785339580"

  # Dry-run ingress rules. Identity-scoped; only the services/methods observed in
  # dry-run violation logs. source is an access level name or "*" (any source).
  # Method names must appear in `gcloud access-context-manager supported-services
  # describe <service>` (logging and pubsub use the short Service.Method form).
  # Services that list no supportedMethods (aiplatform, cloudkms, secretmanager,
  # sqladmin, iamcredentials, monitoring, container) accept only "*"; the API
  # rejects the whole perimeter update otherwise.
  # Role-filter rules use roles instead of per-service operations.
  vpcsc_ingress_rules_base = {
    "github-wif-threat-feed-site" = {
      identities = ["principalSet://iam.googleapis.com/projects/589210153874/locations/global/workloadIdentityPools/threat-feed-build/attribute.workflow_ref/CraftedSignal/threat-feed/.github/workflows/site.yml@refs/heads/main"]
      resources  = [local.vpcsc_prod]
      source     = "*"
      operations = { "iamcredentials.googleapis.com" = ["*"] }
    }
    "threat-feed-site-publisher" = {
      identities = ["serviceAccount:threat-feed-site-publisher@craftedsignal-prod.iam.gserviceaccount.com"]
      resources  = [local.vpcsc_prod]
      source     = "*"
      operations = {
        "storage.googleapis.com"          = ["google.storage.objects.create", "google.storage.objects.get", "google.storage.buckets.testIamPermissions"]
        "artifactregistry.googleapis.com" = ["artifactregistry.googleapis.com/DockerRead", "artifactregistry.googleapis.com/DockerWrite"]
      }
    }
    "github-wif-threat-feed-release" = {
      identities = ["principalSet://iam.googleapis.com/projects/589210153874/locations/global/workloadIdentityPools/threat-feed-build/attribute.workflow_ref/CraftedSignal/threat-feed/.github/workflows/release.yml@refs/heads/main"]
      resources  = [local.vpcsc_prod]
      source     = "*"
      operations = { "iamcredentials.googleapis.com" = ["*"] }
    }
    "threat-feed-release-reader" = {
      identities = ["serviceAccount:threat-feed-bundle-reader@craftedsignal-prod.iam.gserviceaccount.com"]
      resources  = [local.vpcsc_prod]
      source     = "*" # Main-branch release workflow; WIF and bucket IAM narrow access.
      operations = {
        "storage.googleapis.com" = ["google.storage.objects.get"]
      }
    }
    "ti-bot-runtime" = {
      identities = ["serviceAccount:ti-bot@craftedsignal-prod.iam.gserviceaccount.com"]
      resources  = [local.vpcsc_prod]
      source     = google_access_context_manager_access_level.prod_nat.name
      operations = {
        "aiplatform.googleapis.com" = ["*"]
        "storage.googleapis.com"    = ["google.storage.objects.get"]
      }
    }
    "worker-vertex" = {
      identities = ["serviceAccount:craftedsignal-worker@craftedsignal-prod.iam.gserviceaccount.com"]
      resources  = [local.vpcsc_prod]
      source     = google_access_context_manager_access_level.prod_nat.name
      operations = {
        "aiplatform.googleapis.com" = ["*"]
      }
    }
    "kms-version-cleanup" = {
      identities = ["serviceAccount:kms-version-cleanup@craftedsignal-prod.iam.gserviceaccount.com"]
      resources  = [local.vpcsc_prod]
      source     = "*" # Cloud Run
      operations = {
        "cloudkms.googleapis.com"      = ["*"]
        "secretmanager.googleapis.com" = ["*"]
        "sqladmin.googleapis.com"      = ["*"]
        "storage.googleapis.com" = [
          "google.storage.buckets.list",
          "google.storage.objects.list",
        ]
      }
    }
    "feed-notifier-signjwt" = {
      identities = ["serviceAccount:feed-notifier-prod@craftedsignal-prod.iam.gserviceaccount.com"]
      resources  = [local.vpcsc_prod]
      source     = "*" # Cloud Run
      operations = {
        "iamcredentials.googleapis.com" = ["*"]
      }
    }
    "human-operator" = {
      identities = ["user:${var.human_operator_email}"]
      resources  = [local.vpcsc_prod, local.vpcsc_shared]
      source     = google_access_context_manager_access_level.operator.name
      operations = {
        "aiplatform.googleapis.com"       = ["*"]
        "pubsub.googleapis.com"           = ["*"]
        "logging.googleapis.com"          = ["*"]
        "storage.googleapis.com"          = ["*"]
        "cloudkms.googleapis.com"         = ["*"]
        "monitoring.googleapis.com"       = ["*"]
        "secretmanager.googleapis.com"    = ["*"]
        "sqladmin.googleapis.com"         = ["*"]
        "container.googleapis.com"        = ["*"]
        "artifactregistry.googleapis.com" = ["*"] # image push/pull in shared
      }
    }
    "terraform-prod" = {
      identities = ["serviceAccount:sa-terraform-prod@${var.prod_project_id}.iam.gserviceaccount.com"]
      resources  = [local.vpcsc_prod]
      source     = "*"
      operations = merge({
        for service in [
          "cloudkms.googleapis.com", "container.googleapis.com",
          "logging.googleapis.com", "monitoring.googleapis.com",
          "pubsub.googleapis.com", "secretmanager.googleapis.com",
          "sqladmin.googleapis.com", "storage.googleapis.com",
          "iamcredentials.googleapis.com",
        ] : service => ["*"]
        }, {
        "artifactregistry.googleapis.com" = ["ArtifactRegistry.GetRepository", "ArtifactRegistry.SetIamPolicy", "ArtifactRegistry.UpdateRepository"]
      })
    }
    # GetIamPolicy has no supported method/permission selector. Viewer is a
    # supported read-only role filter; it does not grant the service account IAM.
    "terraform-prod-ar-policy-read" = {
      identities = ["serviceAccount:sa-terraform-prod@${var.prod_project_id}.iam.gserviceaccount.com"]
      resources  = [local.vpcsc_prod]
      source     = "*"
      operations = {}
      roles      = ["roles/artifactregistry.viewer"]
    }
    # Terraform state (craftedsignal-tfstate) and image digests live in shared.
    "terraform-prod-shared" = {
      identities = ["serviceAccount:sa-terraform-prod@craftedsignal-prod.iam.gserviceaccount.com"]
      resources  = [local.vpcsc_shared]
      source     = "*" # GitHub runner
      operations = {
        "artifactregistry.googleapis.com" = ["artifactregistry.googleapis.com/DockerRead"]
        "storage.googleapis.com" = [
          "google.storage.buckets.get",
          "google.storage.buckets.testIamPermissions",
          "google.storage.objects.create",
          "google.storage.objects.delete",
          "google.storage.objects.get",
          "google.storage.objects.list",
          "google.storage.objects.update",
        ]
      }
    }
    # Manages the shared project: state, repositories, notification channels.
    "terraform-shared" = {
      identities = ["serviceAccount:sa-terraform-shared@craftedsignal-shared.iam.gserviceaccount.com"]
      resources  = [local.vpcsc_shared]
      source     = "*" # GitHub runner
      operations = {
        "artifactregistry.googleapis.com" = ["*"]
        "logging.googleapis.com"          = local.terraform_shared_logging_methods
        "monitoring.googleapis.com"       = ["*"]
        "storage.googleapis.com"          = ["*"]
      }
    }
    "platform-release" = {
      identities = ["serviceAccount:sa-platform-release@craftedsignal-shared.iam.gserviceaccount.com"]
      resources  = [local.vpcsc_shared]
      source     = "*" # GitHub runner
      operations = {
        "artifactregistry.googleapis.com" = [
          "artifactregistry.googleapis.com/DockerRead",
          "artifactregistry.googleapis.com/DockerWrite",
        ]
      }
    }
    "kms-publisher" = {
      identities = ["serviceAccount:${google_service_account.kms_publish.email}"]
      resources  = [local.vpcsc_shared]
      source     = "*" # GitHub runner
      operations = {
        "artifactregistry.googleapis.com" = [
          "artifactregistry.googleapis.com/DockerRead",
          "artifactregistry.googleapis.com/DockerWrite",
        ]
      }
    }
    "app-image-deploy" = {
      identities = ["serviceAccount:sa-app-image-deploy@craftedsignal-shared.iam.gserviceaccount.com"]
      resources  = [local.vpcsc_shared]
      source     = "*" # GitHub runner
      operations = {
        "artifactregistry.googleapis.com" = ["*"] # ListTags has no method selector
      }
    }
    # Prod GKE nodes pull app, worker, Temporal and Threat Bot images from shared.
    # The pulls arrive with callerIp "private" and no network, so only an
    # identity-scoped rule matches them.
    "gke-node-image-pull" = {
      identities = ["serviceAccount:589210153874-compute@developer.gserviceaccount.com"]
      resources  = [local.vpcsc_shared]
      source     = "*"
      operations = {
        "artifactregistry.googleapis.com" = ["artifactregistry.googleapis.com/DockerRead"]
      }
    }
    "application-deployment" = {
      identities = ["serviceAccount:sa-app-deploy-prod@${var.prod_project_id}.iam.gserviceaccount.com"]
      resources  = [local.vpcsc_prod]
      source     = "*"
      operations = { "container.googleapis.com" = ["*"], "cloudkms.googleapis.com" = ["*"] }
    }
    "bot-deployment" = {
      identities = ["serviceAccount:sa-deploy-prod@${var.prod_project_id}.iam.gserviceaccount.com"]
      resources  = [local.vpcsc_prod]
      source     = "*"
      operations = { "container.googleapis.com" = ["*"], "cloudkms.googleapis.com" = ["*"] }
    }
    "bot-deployment-images" = {
      identities = ["serviceAccount:sa-deploy-prod@${var.prod_project_id}.iam.gserviceaccount.com"]
      resources  = [local.vpcsc_shared]
      source     = "*"
      operations = { "artifactregistry.googleapis.com" = ["artifactregistry.googleapis.com/DockerRead"] }
    }
    "ti-publisher" = {
      identities = ["serviceAccount:sa-ti-publish@${var.project_id}.iam.gserviceaccount.com"]
      resources  = [local.vpcsc_shared]
      source     = "*"
      operations = { "artifactregistry.googleapis.com" = ["*"] }
    }
    "runtime-security-inventory" = {
      identities = ["serviceAccount:sa-runtime-security@${var.project_id}.iam.gserviceaccount.com"]
      resources  = [local.vpcsc_prod, local.vpcsc_shared]
      source     = "*"
      operations = {
        "container.googleapis.com"        = ["*"]
        "artifactregistry.googleapis.com" = ["*"]
      }
    }
    "runtime-security-report-archive" = {
      identities = ["serviceAccount:sa-runtime-security@${var.project_id}.iam.gserviceaccount.com"]
      resources  = [local.vpcsc_shared]
      source     = "*"
      # Cloud Storage checks the caller's permissions while accepting an upload.
      # This permits the check, without granting any additional bucket IAM.
      operations = { "storage.googleapis.com" = ["google.storage.objects.create", "google.storage.buckets.testIamPermissions"] }
    }
    "runtime-security-status" = {
      identities = ["serviceAccount:sa-runtime-security@${var.project_id}.iam.gserviceaccount.com"]
      resources  = [local.vpcsc_shared]
      source     = "*"
      operations = { "logging.googleapis.com" = ["LoggingServiceV2.WriteLogEntries"] }
    }
    "github-wif-runtime-security" = {
      identities = concat(
        ["principal://iam.googleapis.com/projects/671785339580/locations/global/workloadIdentityPools/runtime-security/subject/repo:${var.github_repo}:ref:refs/heads/main"],
        [for subject in local.vpcsc_infra_immutable_subjects : "principal://iam.googleapis.com/projects/671785339580/locations/global/workloadIdentityPools/runtime-security/subject/${subject}"],
        var.public_identity_prepared ? ["principalSet://iam.googleapis.com/projects/671785339580/locations/global/workloadIdentityPools/runtime-security-public/attribute.workflow_ref/CraftedSignal/infrastructure/.github/workflows/runtime-security.yml@refs/heads/main"] : []
      )
      resources  = [local.vpcsc_shared]
      source     = "*"
      operations = { "iamcredentials.googleapis.com" = ["*"] }
    }
    "github-wif-error-reporting" = {
      identities = ["principal://iam.googleapis.com/${google_iam_workload_identity_pool.github.name}/subject/${local.error_reporting_oidc_subject_prefix}:ref:refs/heads/main"]
      resources  = [local.vpcsc_shared]
      source     = "*"
      operations = { "iamcredentials.googleapis.com" = ["*"] }
    }
    "error-reporting-release" = {
      identities = ["serviceAccount:sa-error-reporting@${var.project_id}.iam.gserviceaccount.com"]
      resources  = [local.vpcsc_shared]
      source     = "*"
      operations = { "artifactregistry.googleapis.com" = ["*"] }
    }
    "error-reporting-publish" = {
      identities = ["serviceAccount:error-reporting-prod@${var.prod_project_id}.iam.gserviceaccount.com"]
      resources  = [local.vpcsc_prod]
      source     = "*"
      operations = { "pubsub.googleapis.com" = ["Publisher.Publish"] }
    }
    "terraform-shared-prod-secrets" = {
      identities = ["serviceAccount:sa-terraform-shared@${var.project_id}.iam.gserviceaccount.com"]
      resources  = [local.vpcsc_prod]
      source     = "*"
      operations = { "secretmanager.googleapis.com" = ["*"], "pubsub.googleapis.com" = ["*"] }
    }
    "github-wif-platform" = {
      identities = [local.vpcsc_wif_platform_principal]
      resources  = [local.vpcsc_shared]
      source     = "*" # GitHub runner
      operations = {
        "iamcredentials.googleapis.com" = ["*"]
      }
    }
    "github-wif-infrastructure" = {
      identities = concat(
        [local.vpcsc_wif_infra_principal],
        [for subject in local.vpcsc_infra_immutable_subjects : "principal://iam.googleapis.com/${google_iam_workload_identity_pool.github.name}/subject/${subject}"],
        [for workflow in keys(var.public_identity_prepared ? local.public_workflows : {}) : "principalSet://iam.googleapis.com/projects/671785339580/locations/global/workloadIdentityPools/github-public-actions/attribute.workflow_ref/CraftedSignal/infrastructure/.github/workflows/${workflow}@refs/heads/main" if workflow != "cloudsql-backup-check.yml"]
      )
      resources = [local.vpcsc_prod, local.vpcsc_shared]
      source    = "*" # GitHub runner
      operations = {
        "iamcredentials.googleapis.com" = ["*"]
      }
    }
    "cloudsql-backup-checker" = {
      identities = ["serviceAccount:sa-cloudsql-backup-checker@${var.prod_project_id}.iam.gserviceaccount.com"]
      resources  = [local.vpcsc_prod]
      source     = "*" # GitHub runner
      operations = {
        # The VPC-SC supported-method catalog currently provides no method-level
        # selectors for Cloud SQL Admin; the checker IAM role remains read-only.
        "sqladmin.googleapis.com" = ["*"]
        "logging.googleapis.com"  = ["LoggingServiceV2.WriteLogEntries"]
      }
    }
    "github-wif-cloudsql-backup-check" = {
      identities = concat(["principalSet://iam.googleapis.com/${google_iam_workload_identity_pool.github.name}/attribute.workflow_ref/${var.github_repo}/.github/workflows/cloudsql-backup-check.yml@refs/heads/main"], var.public_identity_prepared ? ["principalSet://iam.googleapis.com/projects/671785339580/locations/global/workloadIdentityPools/github-public-actions/attribute.workflow_ref/CraftedSignal/infrastructure/.github/workflows/cloudsql-backup-check.yml@refs/heads/main"] : [])
      resources  = [local.vpcsc_prod]
      source     = "*" # GitHub runner
      operations = {
        "iamcredentials.googleapis.com" = ["*"]
      }
    }
    "state-audit-org-sink-writer" = {
      identities = [var.state_audit_organization_sink_writer_identity]
      resources  = [local.vpcsc_shared]
      source     = "*"
      operations = {
        "logging.googleapis.com" = ["LoggingServiceV2.WriteLogEntries"]
      }
    }
  }

  # Recovery source independence applies only to exact dedicated identities.
  # The sink writer is separate and receives only the shared Logging path.
  # An optional reader has no runtime identity until its production deployment
  # exists. A nonexistent principal rejects the entire ACM perimeter update.
  vpcsc_ingress_rules = merge(local.vpcsc_ingress_rules_base, var.feed_reader_runtime_identity_ready ? {
    "feed-reader-runtime" = {
      identities = ["serviceAccount:feed-reader-prod@craftedsignal-prod.iam.gserviceaccount.com"]
      resources  = [local.vpcsc_prod]
      source     = "*" # Cloud Run identity; bucket IAM restricts the approved catalog paths.
      operations = { "storage.googleapis.com" = ["google.storage.objects.get"] }
    }
    } : {}, var.enable_downloads ? {
    "github-wif-downloads" = {
      identities = [local.downloads_release_principal_set]
      resources  = [local.vpcsc_shared]
      source     = "*" # GitHub runner
      operations = { "iamcredentials.googleapis.com" = ["*"] }
    }
    "downloads-release" = {
      identities = ["serviceAccount:sa-downloads-release@${var.project_id}.iam.gserviceaccount.com"]
      resources  = [local.vpcsc_shared]
      source     = "*" # GitHub runner
      operations = {
        "artifactregistry.googleapis.com" = [
          "artifactregistry.googleapis.com/DockerRead",
          "artifactregistry.googleapis.com/DockerWrite",
        ]
      }
    }
    } : {}, local.breakglass_enabled ? {
    "terraform-shared" = merge(local.vpcsc_ingress_rules_base["terraform-shared"], {
      operations = merge(local.vpcsc_ingress_rules_base["terraform-shared"].operations, {
        # Keep the normal shared metric boundary during recovery.
        "logging.googleapis.com" = local.terraform_shared_logging_methods
      })
    })
    "breakglass-humans" = {
      identities = [for email in sort(tolist(var.breakglass_user_emails)) : "user:${email}"]
      resources  = [local.vpcsc_prod, local.vpcsc_shared]
      source     = "*"
      operations = {
        for service in [
          "aiplatform.googleapis.com", "artifactregistry.googleapis.com",
          "cloudkms.googleapis.com", "container.googleapis.com",
          "iamcredentials.googleapis.com", "logging.googleapis.com",
          "monitoring.googleapis.com", "pubsub.googleapis.com",
          "secretmanager.googleapis.com", "sqladmin.googleapis.com", "storage.googleapis.com",
        ] : service => ["*"]
      }
    }
    "breakglass-log-writer" = {
      identities = [google_logging_organization_sink.breakglass[0].writer_identity]
      resources  = [local.vpcsc_shared]
      source     = "*"
      operations = {
        "logging.googleapis.com" = ["LoggingServiceV2.WriteLogEntries"]
      }
    }
  } : {})
}

resource "google_access_context_manager_service_perimeter" "craftedsignal" {
  parent                    = "accessPolicies/${google_access_context_manager_access_policy.organization.name}"
  name                      = "accessPolicies/${google_access_context_manager_access_policy.organization.name}/servicePerimeters/craftedsignal"
  title                     = var.enforce_vpc_service_controls ? "CraftedSignal enforced perimeter" : "CraftedSignal dry-run perimeter"
  description               = "Reviewed production/shared service boundary; the dry-run specification mirrors the enforced rules."
  perimeter_type            = "PERIMETER_TYPE_REGULAR"
  use_explicit_dry_run_spec = true

  spec {
    resources = [local.vpcsc_prod, local.vpcsc_shared]

    restricted_services = [
      "aiplatform.googleapis.com",
      "artifactregistry.googleapis.com",
      "cloudkms.googleapis.com",
      "container.googleapis.com",
      "iamcredentials.googleapis.com",
      "logging.googleapis.com",
      "monitoring.googleapis.com",
      "pubsub.googleapis.com",
      "secretmanager.googleapis.com",
      "sqladmin.googleapis.com",
      "storage.googleapis.com",
    ]

    dynamic "ingress_policies" {
      for_each = {
        for title, rule in local.vpcsc_ingress_rules : title => rule
        if title != "state-audit-org-sink-writer" || var.state_audit_organization_sink_writer_identity != ""
      }

      content {
        title = ingress_policies.key

        ingress_from {
          identities = ingress_policies.value.identities

          sources {
            access_level = ingress_policies.value.source
          }
        }

        ingress_to {
          resources = ingress_policies.value.resources
          roles     = try(ingress_policies.value.roles, null)

          dynamic "operations" {
            for_each = ingress_policies.value.operations

            content {
              service_name = operations.key

              dynamic "method_selectors" {
                for_each = operations.value

                content {
                  method = method_selectors.value
                }
              }
            }
          }
        }
      }
    }

    # GKE nodes pull docker-cache images from the shared Artifact Registry project.
    # This is perimeter EGRESS (observed as EG / NETWORK_NOT_IN_SAME_SERVICE_PERIMETER).
    egress_policies {
      egress_from {
        identity_type = "ANY_IDENTITY"
      }

      egress_to {
        resources = ["projects/342927644502"]

        operations {
          service_name = "artifactregistry.googleapis.com"

          method_selectors {
            method = "artifactregistry.googleapis.com/DockerRead"
          }
        }
      }
    }
  }

  dynamic "status" {
    for_each = var.enforce_vpc_service_controls ? [true] : []
    content {
      resources = [local.vpcsc_prod, local.vpcsc_shared]

      restricted_services = [
        "aiplatform.googleapis.com",
        "artifactregistry.googleapis.com",
        "cloudkms.googleapis.com",
        "container.googleapis.com",
        "iamcredentials.googleapis.com",
        "logging.googleapis.com",
        "monitoring.googleapis.com",
        "pubsub.googleapis.com",
        "secretmanager.googleapis.com",
        "sqladmin.googleapis.com",
        "storage.googleapis.com",
      ]

      dynamic "ingress_policies" {
        for_each = {
          for title, rule in local.vpcsc_ingress_rules : title => rule
          if title != "state-audit-org-sink-writer" || var.state_audit_organization_sink_writer_identity != ""
        }

        content {
          title = ingress_policies.key

          ingress_from {
            identities = ingress_policies.value.identities

            sources {
              access_level = ingress_policies.value.source
            }
          }

          ingress_to {
            resources = ingress_policies.value.resources
            roles     = try(ingress_policies.value.roles, null)

            dynamic "operations" {
              for_each = ingress_policies.value.operations

              content {
                service_name = operations.key

                dynamic "method_selectors" {
                  for_each = operations.value

                  content {
                    method = method_selectors.value
                  }
                }
              }
            }
          }
        }
      }

      # GKE nodes pull docker-cache images from the shared Artifact Registry project.
      # This is perimeter EGRESS (observed as EG / NETWORK_NOT_IN_SAME_SERVICE_PERIMETER).
      egress_policies {
        egress_from {
          identity_type = "ANY_IDENTITY"
        }

        egress_to {
          resources = ["projects/342927644502"]

          operations {
            service_name = "artifactregistry.googleapis.com"

            method_selectors {
              method = "artifactregistry.googleapis.com/DockerRead"
            }
          }
        }
      }
    }
  }

  lifecycle {
    prevent_destroy = true
    precondition {
      condition     = !var.enforce_vpc_service_controls || var.operator_access_cidrs != tolist(["192.0.2.1/32"])
      error_message = "Enforcement requires real operator CIDRs from private inputs; the documentation-only default would lock out operators."
    }
  }
}
