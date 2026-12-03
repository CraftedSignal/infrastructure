# Resource-management permissions required by this repository's Terraform
# stack. Deliberately excluded: secret payload reads, Storage object access,
# KMS cryptographic use, Cloud SQL query/import/export, and IAP administration.
locals {
  terraform_provisioner_role_id = "craftedsignalTerraform${title(var.environment)}"

  terraform_provisioner_permissions = concat([
    # Compute networking, load balancing, Cloud Armor, and project metadata.
    "compute.addresses.create",
    "compute.addresses.createInternal",
    "compute.addresses.delete",
    "compute.addresses.deleteInternal",
    "compute.addresses.get",
    "compute.addresses.list",
    "compute.addresses.setLabels",
    "compute.addresses.use",
    "compute.addresses.useInternal",
    "compute.backendServices.create",
    "compute.backendServices.delete",
    "compute.backendServices.get",
    "compute.backendServices.list",
    "compute.backendServices.setSecurityPolicy",
    "compute.backendServices.update",
    "compute.backendServices.use",
    "compute.disks.addResourcePolicies",
    "compute.disks.get",
    "compute.disks.list",
    "compute.disks.removeResourcePolicies",
    "compute.firewalls.create",
    "compute.firewalls.delete",
    "compute.firewalls.get",
    "compute.firewalls.list",
    "compute.firewalls.update",
    "compute.globalAddresses.create",
    "compute.globalAddresses.createInternal",
    "compute.globalAddresses.delete",
    "compute.globalAddresses.deleteInternal",
    "compute.globalAddresses.get",
    "compute.globalAddresses.list",
    "compute.globalAddresses.setLabels",
    "compute.globalAddresses.use",
    "compute.globalForwardingRules.create",
    "compute.globalForwardingRules.delete",
    "compute.globalForwardingRules.get",
    "compute.globalForwardingRules.list",
    "compute.globalForwardingRules.setLabels",
    "compute.globalForwardingRules.setTarget",
    "compute.globalForwardingRules.update",
    "compute.globalOperations.get",
    "compute.globalOperations.list",
    "compute.healthChecks.get",
    "compute.healthChecks.list",
    "compute.healthChecks.useReadOnly",
    "compute.instanceGroupManagers.list",
    "compute.networkEndpointGroups.get",
    "compute.networkEndpointGroups.list",
    "compute.networkEndpointGroups.use",
    "compute.networks.addPeering",
    "compute.networks.create",
    "compute.networks.delete",
    "compute.networks.get",
    "compute.networks.list",
    "compute.networks.removePeering",
    "compute.networks.updatePeering",
    "compute.networks.use",
    "compute.projects.get",
    "compute.projects.setCommonInstanceMetadata",
    "compute.regionNetworkEndpointGroups.create",
    "compute.regionNetworkEndpointGroups.delete",
    "compute.regionNetworkEndpointGroups.get",
    "compute.regionNetworkEndpointGroups.list",
    "compute.regionNetworkEndpointGroups.use",
    "compute.regionOperations.get",
    "compute.regionOperations.list",
    "compute.resourcePolicies.create",
    "compute.resourcePolicies.delete",
    "compute.resourcePolicies.get",
    "compute.resourcePolicies.list",
    "compute.resourcePolicies.update",
    "compute.resourcePolicies.use",
    "compute.routers.create",
    "compute.routers.delete",
    "compute.routers.get",
    "compute.routers.list",
    "compute.routers.update",
    "compute.routers.use",
    "compute.routes.create",
    "compute.routes.delete",
    "compute.routes.get",
    "compute.routes.list",
    "compute.securityPolicies.create",
    "compute.securityPolicies.delete",
    "compute.securityPolicies.get",
    "compute.securityPolicies.list",
    "compute.securityPolicies.setLabels",
    "compute.securityPolicies.update",
    "compute.securityPolicies.use",
    "compute.sslCertificates.create",
    "compute.sslCertificates.delete",
    "compute.sslCertificates.get",
    "compute.sslCertificates.list",
    "compute.sslPolicies.create",
    "compute.sslPolicies.delete",
    "compute.sslPolicies.get",
    "compute.sslPolicies.list",
    "compute.sslPolicies.listAvailableFeatures",
    "compute.sslPolicies.update",
    "compute.sslPolicies.use",
    "compute.subnetworks.create",
    "compute.subnetworks.delete",
    "compute.subnetworks.get",
    "compute.subnetworks.list",
    "compute.subnetworks.setPrivateIpGoogleAccess",
    "compute.subnetworks.update",
    "compute.subnetworks.use",
    "compute.targetHttpsProxies.create",
    "compute.targetHttpsProxies.delete",
    "compute.targetHttpsProxies.get",
    "compute.targetHttpsProxies.list",
    "compute.targetHttpsProxies.setQuicOverride",
    "compute.targetHttpsProxies.setSslCertificates",
    "compute.targetHttpsProxies.setSslPolicy",
    "compute.targetHttpsProxies.setUrlMap",
    "compute.targetHttpsProxies.update",
    "compute.targetHttpsProxies.use",
    "compute.urlMaps.create",
    "compute.urlMaps.delete",
    "compute.urlMaps.get",
    "compute.urlMaps.list",
    "compute.urlMaps.update",
    "compute.urlMaps.use",
    "compute.urlMaps.validate",
    "compute.zoneOperations.get",
    "compute.zoneOperations.list",

    # GKE cluster lifecycle. Kubernetes objects use the Kubernetes provider.
    "container.clusters.connect",
    "container.clusters.create",
    "container.clusters.delete",
    "container.clusters.get",
    "container.clusters.list",
    "container.clusters.update",
    "container.operations.get",
    "container.operations.list",

    # Cloud Run services and jobs; excludes execution, override, and SSH access.
    "run.jobs.create",
    "run.jobs.delete",
    "run.jobs.get",
    "run.jobs.getIamPolicy",
    "run.jobs.list",
    "run.jobs.setIamPolicy",
    "run.jobs.update",
    "run.operations.get",
    "run.operations.list",
    "run.services.create",
    "run.services.delete",
    "run.services.get",
    "run.services.getIamPolicy",
    "run.services.list",
    "run.services.setIamPolicy",
    "run.services.update",

    # Pub/Sub resource and IAM lifecycle; no publish or subscription consume.
    "pubsub.subscriptions.create",
    "pubsub.subscriptions.delete",
    "pubsub.subscriptions.get",
    "pubsub.subscriptions.getIamPolicy",
    "pubsub.subscriptions.list",
    "pubsub.subscriptions.setIamPolicy",
    "pubsub.subscriptions.update",
    "pubsub.topics.attachSubscription",
    "pubsub.topics.create",
    "pubsub.topics.delete",
    "pubsub.topics.detachSubscription",
    "pubsub.topics.get",
    "pubsub.topics.getIamPolicy",
    "pubsub.topics.list",
    "pubsub.topics.setIamPolicy",
    "pubsub.topics.update",

    # Cloud Scheduler job lifecycle. fullView is required to refresh headers.
    "cloudscheduler.jobs.create",
    "cloudscheduler.jobs.delete",
    "cloudscheduler.jobs.enable",
    "cloudscheduler.jobs.fullView",
    "cloudscheduler.jobs.get",
    "cloudscheduler.jobs.list",
    "cloudscheduler.jobs.pause",
    "cloudscheduler.jobs.run",
    "cloudscheduler.jobs.update",
    "cloudscheduler.locations.get",
    "cloudscheduler.locations.list",

    # Firestore database, composite-index and field-TTL lifecycle only; no
    # document or export/import access. Index and field changes are
    # long-running operations that the provider polls.
    "datastore.databases.create",
    "datastore.databases.delete",
    "datastore.databases.get",
    "datastore.databases.getMetadata",
    "datastore.databases.list",
    "datastore.databases.update",

    # Cloud SQL infrastructure without SQL execution, import, or export.
    "cloudsql.databases.create",
    "cloudsql.databases.delete",
    "cloudsql.databases.get",
    "cloudsql.databases.list",
    "cloudsql.databases.update",
    "cloudsql.instances.create",
    "cloudsql.instances.delete",
    "cloudsql.instances.get",
    "cloudsql.instances.list",
    "cloudsql.instances.update",
    "cloudsql.users.create",
    "cloudsql.users.delete",
    "cloudsql.users.get",
    "cloudsql.users.list",
    "cloudsql.users.update",

    # KMS resource lifecycle and IAM; no encrypt/decrypt/sign permissions.
    "cloudkms.cryptoKeys.create",
    "cloudkms.cryptoKeys.delete",
    "cloudkms.cryptoKeys.get",
    "cloudkms.cryptoKeys.getIamPolicy",
    "cloudkms.cryptoKeys.list",
    "cloudkms.cryptoKeys.setIamPolicy",
    "cloudkms.cryptoKeys.update",
    "cloudkms.cryptoKeyVersions.create",
    "cloudkms.cryptoKeyVersions.delete",
    "cloudkms.cryptoKeyVersions.destroy",
    "cloudkms.cryptoKeyVersions.get",
    "cloudkms.cryptoKeyVersions.list",
    "cloudkms.cryptoKeyVersions.restore",
    "cloudkms.cryptoKeyVersions.update",
    "cloudkms.keyRings.create",
    "cloudkms.keyRings.delete",
    "cloudkms.keyRings.get",
    "cloudkms.keyRings.getIamPolicy",
    "cloudkms.keyRings.list",
    "cloudkms.keyRings.setIamPolicy",
    "cloudkms.locations.get",
    "cloudkms.locations.list",
    "cloudkms.operations.get",

    # Service-account, custom-role, and project-IAM resources in this stack.
    "iam.roles.create",
    "iam.roles.delete",
    "iam.roles.get",
    "iam.roles.list",
    "iam.roles.undelete",
    "iam.roles.update",
    "iam.serviceAccounts.create",
    "iam.serviceAccounts.delete",
    "iam.serviceAccounts.disable",
    "iam.serviceAccounts.enable",
    "iam.serviceAccounts.get",
    "iam.serviceAccounts.getIamPolicy",
    "iam.serviceAccounts.list",
    "iam.serviceAccounts.setIamPolicy",
    "iam.serviceAccounts.undelete",
    "iam.serviceAccounts.update",
    "resourcemanager.projects.get",
    "resourcemanager.projects.getIamPolicy",
    "resourcemanager.projects.setIamPolicy",

    # Terraform manages IAM on the Binary Authorization attestor note. Note
    # CRUD remains in the scoped predefined notes.editor binding.
    "containeranalysis.notes.getIamPolicy",
    "containeranalysis.notes.setIamPolicy",

    # Secret metadata, versions, and IAM; no secret payload access.
    "secretmanager.locations.get",
    "secretmanager.locations.list",
    "secretmanager.secrets.create",
    "secretmanager.secrets.delete",
    "secretmanager.secrets.get",
    "secretmanager.secrets.getIamPolicy",
    "secretmanager.secrets.list",
    "secretmanager.secrets.setIamPolicy",
    "secretmanager.secrets.update",
    "secretmanager.versions.add",
    "secretmanager.versions.destroy",
    "secretmanager.versions.disable",
    "secretmanager.versions.enable",
    "secretmanager.versions.get",
    "secretmanager.versions.list",

    # Bucket lifecycle and bucket IAM; no object data permissions.
    "orgpolicy.policy.get",
    "storage.buckets.create",
    "storage.buckets.delete",
    "storage.buckets.enableObjectRetention",
    "storage.buckets.get",
    "storage.buckets.getIamPolicy",
    "storage.buckets.list",
    "storage.buckets.setIamPolicy",
    "storage.buckets.update",

    # Private DNS logging policy.
    "dns.policies.create",
    "dns.policies.delete",
    "dns.policies.get",
    "dns.policies.list",
    "dns.policies.update",
    "dns.projects.get",

    # API activation and private service networking.
    "serviceusage.operations.get",
    "serviceusage.services.enable",
    "serviceusage.services.get",
    "serviceusage.services.list",
    "serviceusage.services.use",
    "servicenetworking.operations.get",
    "servicenetworking.operations.list",
    "servicenetworking.services.addPeering",
    "servicenetworking.services.addSubnetwork",
    "servicenetworking.services.deleteConnection",
    "servicenetworking.services.get",
    "servicenetworking.services.getConsumerConfig",
    "servicenetworking.services.updateConsumerConfig",
    "servicenetworking.services.use",

    # reCAPTCHA site-key lifecycle; no assessment creation or annotation.
    "recaptchaenterprise.keys.create",
    "recaptchaenterprise.keys.delete",
    "recaptchaenterprise.keys.get",
    "recaptchaenterprise.keys.list",
    "recaptchaenterprise.keys.update",
    "recaptchaenterprise.projectmetadata.get",
    ], var.enable_downloads ? [
    "datastore.indexes.create",
    "datastore.indexes.delete",
    "datastore.indexes.get",
    "datastore.indexes.list",
    "datastore.indexes.update",
    "datastore.operations.get",
  ] : [])
}

resource "google_project_iam_custom_role" "terraform_provisioner" {
  role_id     = local.terraform_provisioner_role_id
  title       = "CraftedSignal Terraform Provisioner (${var.environment})"
  description = "Least-privilege resource management for the CraftedSignal Terraform stack"
  project     = var.project_id
  permissions = local.terraform_provisioner_permissions
  stage       = "GA"
}

resource "google_project_iam_member" "terraform_provisioner" {
  project = var.project_id
  role    = "projects/${var.project_id}/roles/${local.terraform_provisioner_role_id}"
  member  = "serviceAccount:${google_service_account.terraform.email}"

  depends_on = [google_project_iam_custom_role.terraform_provisioner]
}

# The Kubernetes and Helm providers authenticate through the GKE IAM DNS
# endpoint. This predefined role grants Kubernetes object lifecycle access
# without granting cluster creation, deletion, or IAM administration.
resource "google_project_iam_member" "terraform_kubernetes_developer" {
  project = var.project_id
  role    = "roles/container.developer"
  member  = "serviceAccount:${google_service_account.terraform.email}"
}

resource "google_secret_manager_secret_iam_member" "terraform_secret_payload_access" {
  for_each = var.terraform_secret_payload_secret_ids

  project   = var.project_id
  secret_id = each.value
  role      = "roles/secretmanager.secretAccessor"
  member    = "serviceAccount:${google_service_account.terraform.email}"
}
