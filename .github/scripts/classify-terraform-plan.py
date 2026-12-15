#!/usr/bin/env python3
"""Classify private Terraform JSON diagnostics without printing their contents.

Usage: classify-terraform-plan.py --json-log FILE --stderr-log FILE --exit-code N
Output is a JSON object containing only fixed keys/categories, counts, booleans,
provider families, approved resource types, and permission identifiers from
fixed allowlists. It must not be used to print or upload the input files.
Permission/API literal matches and stderr matches are hints, not confirmed
denials or grounds to change access.
"""

import argparse
import collections
import json
from pathlib import Path
import re
import runpy
import sys

MAX_LOG_BYTES = 64 * 1024 * 1024

# Classification is deliberately conservative; an unknown error remains unknown.
# In particular, the word "timeout" alone commonly appears in a valid plan.
CATEGORY_PATTERNS = {
    "permission_denied": r"\bpermission[_ ]?denied\b|\bpermission\s+['\"][^'\"]+['\"]\s+(?:denied|is required)\b|\b(?:error|status(?: code)?|http(?: status)?)\s*[:=]?\s*403\b",
    "authentication": r"\bunauthenticated\b|\binvalid credentials\b|\b(?:error|status(?: code)?|http(?: status)?)\s*[:=]?\s*401\b",
    "not_found": r"\bnot[_ ]?found\b|\b(?:error|status(?: code)?|http(?: status)?)\s*[:=]?\s*404\b",
    "invalid_argument": r"\binvalid[_ ]?argument\b|\b(?:error|status(?: code)?|http(?: status)?)\s*[:=]?\s*400\b",
    "rate_limit": r"\bresource[_ ]?exhausted\b|\brate[ -]limit(?:ed|ing)?\b|\b(?:error|status(?: code)?|http(?: status)?)\s*[:=]?\s*429\b",
    "service_perimeter": r"\bvpc[._ -]service[._ -]controls\b|\bservice perimeter\b",
    "state_lock": r"\berror acquiring the state lock\b|\bfailed to acquire (?:the )?state lock\b|\berror locking state\b",
    "timeout": r"\bcontext deadline exceeded\b|\bdeadline exceeded\b|\btimed out\b|\bi/o timeout\b",
}
PATTERNS = {name: re.compile(pattern, re.IGNORECASE) for name, pattern in CATEGORY_PATTERNS.items()}

# Never copy arbitrary provider text into CI logs, even if it resembles a
# permission. Add a reviewed identifier here to make it eligible for output.
ALLOWED_PERMISSIONS = frozenset({
    "accesscontextmanager.accesspolicies.get",
    "billing.accounts.get",
    "billing.budgets.get",
    "cloudkms.cryptokeys.get",
    "compute.backendservices.get",
    "container.clusters.get",
    "iam.serviceaccounts.get",
    "logging.sinks.get",
    "monitoring.alertpolicies.get",
    "pubsub.subscriptions.get",
    "pubsub.subscriptions.getiampolicy",
    "pubsub.topics.get",
    "pubsub.topics.getiampolicy",
    "resourcemanager.projects.get",
    "resourcemanager.projects.getiampolicy",
    "secretmanager.secrets.get",
    "secretmanager.secrets.getiampolicy",
    "serviceusage.services.list",
    "storage.buckets.get",
    "storage.buckets.getiampolicy",
})
PERMISSION_PATTERN = re.compile(
    r"\bpermission\s+['\"]([a-z][a-z0-9]*(?:\.[a-z][a-z0-9]*){1,4})['\"]\s+(?:denied|is required)\b",
    re.IGNORECASE,
)

# Fixed public identifiers copied from the committed Terraform provisioner
# permissions and module/environment API constants. Matches below are hints,
# not proof of a denied permission or a request to change any grant.
ALLOWED_PERMISSION_HINTS = frozenset({
    'artifactregistry.repositories.create',
    'artifactregistry.repositories.delete',
    'artifactregistry.repositories.get',
    'artifactregistry.repositories.getIamPolicy',
    'artifactregistry.repositories.setIamPolicy',
    'artifactregistry.repositories.update',
    'certificatemanager.certmapentries.create',
    'certificatemanager.certmapentries.delete',
    'certificatemanager.certmapentries.get',
    'certificatemanager.certmapentries.update',
    'certificatemanager.certmaps.create',
    'certificatemanager.certmaps.delete',
    'certificatemanager.certmaps.get',
    'certificatemanager.certmaps.update',
    'certificatemanager.certmaps.use',
    'certificatemanager.certs.create',
    'certificatemanager.certs.delete',
    'certificatemanager.certs.get',
    'certificatemanager.certs.update',
    'certificatemanager.certs.use',
    'certificatemanager.dnsauthorizations.create',
    'certificatemanager.dnsauthorizations.delete',
    'certificatemanager.dnsauthorizations.get',
    'certificatemanager.dnsauthorizations.update',
    'certificatemanager.dnsauthorizations.use',
    'certificatemanager.operations.get',
    'cloudkms.cryptoKeyVersions.create',
    'cloudkms.cryptoKeyVersions.delete',
    'cloudkms.cryptoKeyVersions.destroy',
    'cloudkms.cryptoKeyVersions.get',
    'cloudkms.cryptoKeyVersions.list',
    'cloudkms.cryptoKeyVersions.restore',
    'cloudkms.cryptoKeyVersions.update',
    'cloudkms.cryptoKeys.create',
    'cloudkms.cryptoKeys.delete',
    'cloudkms.cryptoKeys.get',
    'cloudkms.cryptoKeys.getIamPolicy',
    'cloudkms.cryptoKeys.list',
    'cloudkms.cryptoKeys.setIamPolicy',
    'cloudkms.cryptoKeys.update',
    'cloudkms.keyRings.create',
    'cloudkms.keyRings.delete',
    'cloudkms.keyRings.get',
    'cloudkms.keyRings.getIamPolicy',
    'cloudkms.keyRings.list',
    'cloudkms.keyRings.setIamPolicy',
    'cloudkms.locations.get',
    'cloudkms.locations.list',
    'cloudkms.operations.get',
    'cloudscheduler.jobs.create',
    'cloudscheduler.jobs.delete',
    'cloudscheduler.jobs.enable',
    'cloudscheduler.jobs.fullView',
    'cloudscheduler.jobs.get',
    'cloudscheduler.jobs.list',
    'cloudscheduler.jobs.pause',
    'cloudscheduler.jobs.run',
    'cloudscheduler.jobs.update',
    'cloudscheduler.locations.get',
    'cloudscheduler.locations.list',
    'cloudsql.databases.create',
    'cloudsql.databases.delete',
    'cloudsql.databases.get',
    'cloudsql.databases.list',
    'cloudsql.databases.update',
    'cloudsql.instances.create',
    'cloudsql.instances.delete',
    'cloudsql.instances.get',
    'cloudsql.instances.list',
    'cloudsql.instances.update',
    'cloudsql.users.create',
    'cloudsql.users.delete',
    'cloudsql.users.get',
    'cloudsql.users.list',
    'cloudsql.users.update',
    'compute.addresses.create',
    'compute.addresses.createInternal',
    'compute.addresses.delete',
    'compute.addresses.deleteInternal',
    'compute.addresses.get',
    'compute.addresses.list',
    'compute.addresses.setLabels',
    'compute.addresses.use',
    'compute.addresses.useInternal',
    'compute.backendServices.create',
    'compute.backendServices.delete',
    'compute.backendServices.get',
    'compute.backendServices.list',
    'compute.backendServices.setSecurityPolicy',
    'compute.backendServices.update',
    'compute.backendServices.use',
    'compute.disks.addResourcePolicies',
    'compute.disks.get',
    'compute.disks.list',
    'compute.disks.removeResourcePolicies',
    'compute.firewalls.create',
    'compute.firewalls.delete',
    'compute.firewalls.get',
    'compute.firewalls.list',
    'compute.firewalls.update',
    'compute.globalAddresses.create',
    'compute.globalAddresses.createInternal',
    'compute.globalAddresses.delete',
    'compute.globalAddresses.deleteInternal',
    'compute.globalAddresses.get',
    'compute.globalAddresses.list',
    'compute.globalAddresses.setLabels',
    'compute.globalAddresses.use',
    'compute.globalForwardingRules.create',
    'compute.globalForwardingRules.delete',
    'compute.globalForwardingRules.get',
    'compute.globalForwardingRules.list',
    'compute.globalForwardingRules.setLabels',
    'compute.globalForwardingRules.setTarget',
    'compute.globalForwardingRules.update',
    'compute.globalOperations.get',
    'compute.globalOperations.list',
    'compute.healthChecks.get',
    'compute.healthChecks.list',
    'compute.healthChecks.useReadOnly',
    'compute.instanceGroupManagers.list',
    'compute.networkEndpointGroups.get',
    'compute.networkEndpointGroups.list',
    'compute.networkEndpointGroups.use',
    'compute.networks.addPeering',
    'compute.networks.create',
    'compute.networks.delete',
    'compute.networks.get',
    'compute.networks.list',
    'compute.networks.removePeering',
    'compute.networks.updatePeering',
    'compute.networks.use',
    'compute.projects.get',
    'compute.projects.setCommonInstanceMetadata',
    'compute.regionNetworkEndpointGroups.create',
    'compute.regionNetworkEndpointGroups.delete',
    'compute.regionNetworkEndpointGroups.get',
    'compute.regionNetworkEndpointGroups.list',
    'compute.regionNetworkEndpointGroups.use',
    'compute.regionOperations.get',
    'compute.regionOperations.list',
    'compute.resourcePolicies.create',
    'compute.resourcePolicies.delete',
    'compute.resourcePolicies.get',
    'compute.resourcePolicies.list',
    'compute.resourcePolicies.update',
    'compute.resourcePolicies.use',
    'compute.routers.create',
    'compute.routers.delete',
    'compute.routers.get',
    'compute.routers.list',
    'compute.routers.update',
    'compute.routers.use',
    'compute.routes.create',
    'compute.routes.delete',
    'compute.routes.get',
    'compute.routes.list',
    'compute.securityPolicies.create',
    'compute.securityPolicies.delete',
    'compute.securityPolicies.get',
    'compute.securityPolicies.list',
    'compute.securityPolicies.setLabels',
    'compute.securityPolicies.update',
    'compute.securityPolicies.use',
    'compute.sslCertificates.create',
    'compute.sslCertificates.delete',
    'compute.sslCertificates.get',
    'compute.sslCertificates.list',
    'compute.sslPolicies.create',
    'compute.sslPolicies.delete',
    'compute.sslPolicies.get',
    'compute.sslPolicies.list',
    'compute.sslPolicies.listAvailableFeatures',
    'compute.sslPolicies.update',
    'compute.sslPolicies.use',
    'compute.subnetworks.create',
    'compute.subnetworks.delete',
    'compute.subnetworks.get',
    'compute.subnetworks.list',
    'compute.subnetworks.setPrivateIpGoogleAccess',
    'compute.subnetworks.update',
    'compute.subnetworks.use',
    'compute.targetHttpProxies.create',
    'compute.targetHttpProxies.delete',
    'compute.targetHttpProxies.get',
    'compute.targetHttpProxies.list',
    'compute.targetHttpProxies.setUrlMap',
    'compute.targetHttpProxies.update',
    'compute.targetHttpProxies.use',
    'compute.targetHttpsProxies.create',
    'compute.targetHttpsProxies.delete',
    'compute.targetHttpsProxies.get',
    'compute.targetHttpsProxies.list',
    'compute.targetHttpsProxies.setQuicOverride',
    'compute.targetHttpsProxies.setSslCertificates',
    'compute.targetHttpsProxies.setSslPolicy',
    'compute.targetHttpsProxies.setUrlMap',
    'compute.targetHttpsProxies.update',
    'compute.targetHttpsProxies.use',
    'compute.urlMaps.create',
    'compute.urlMaps.delete',
    'compute.urlMaps.get',
    'compute.urlMaps.list',
    'compute.urlMaps.update',
    'compute.urlMaps.use',
    'compute.urlMaps.validate',
    'compute.zoneOperations.get',
    'compute.zoneOperations.list',
    'container.clusters.connect',
    'container.clusters.create',
    'container.clusters.delete',
    'container.clusters.get',
    'container.clusters.list',
    'container.clusters.update',
    'container.operations.get',
    'container.operations.list',
    'containeranalysis.notes.getIamPolicy',
    'containeranalysis.notes.setIamPolicy',
    'datastore.databases.create',
    'datastore.databases.delete',
    'datastore.databases.get',
    'datastore.databases.getMetadata',
    'datastore.databases.list',
    'datastore.databases.update',
    'datastore.indexes.create',
    'datastore.indexes.delete',
    'datastore.indexes.get',
    'datastore.indexes.list',
    'datastore.indexes.update',
    'datastore.operations.get',
    'dns.policies.create',
    'dns.policies.delete',
    'dns.policies.get',
    'dns.policies.list',
    'dns.policies.update',
    'dns.projects.get',
    'iam.googleapis.com/workloadIdentityPoolProviders.create',
    'iam.googleapis.com/workloadIdentityPoolProviders.delete',
    'iam.googleapis.com/workloadIdentityPoolProviders.get',
    'iam.googleapis.com/workloadIdentityPoolProviders.undelete',
    'iam.googleapis.com/workloadIdentityPoolProviders.update',
    'iam.googleapis.com/workloadIdentityPools.create',
    'iam.googleapis.com/workloadIdentityPools.delete',
    'iam.googleapis.com/workloadIdentityPools.get',
    'iam.googleapis.com/workloadIdentityPools.getAttestationRules',
    'iam.googleapis.com/workloadIdentityPools.undelete',
    'iam.googleapis.com/workloadIdentityPools.update',
    'iam.roles.create',
    'iam.roles.delete',
    'iam.roles.get',
    'iam.roles.list',
    'iam.roles.undelete',
    'iam.roles.update',
    'iam.serviceAccounts.create',
    'iam.serviceAccounts.delete',
    'iam.serviceAccounts.disable',
    'iam.serviceAccounts.enable',
    'iam.serviceAccounts.get',
    'iam.serviceAccounts.getIamPolicy',
    'iam.serviceAccounts.list',
    'iam.serviceAccounts.setIamPolicy',
    'iam.serviceAccounts.undelete',
    'iam.serviceAccounts.update',
    'orgpolicy.policy.get',
    'pubsub.subscriptions.create',
    'pubsub.subscriptions.delete',
    'pubsub.subscriptions.get',
    'pubsub.subscriptions.getIamPolicy',
    'pubsub.subscriptions.list',
    'pubsub.subscriptions.setIamPolicy',
    'pubsub.subscriptions.update',
    'pubsub.topics.attachSubscription',
    'pubsub.topics.create',
    'pubsub.topics.delete',
    'pubsub.topics.detachSubscription',
    'pubsub.topics.get',
    'pubsub.topics.getIamPolicy',
    'pubsub.topics.list',
    'pubsub.topics.setIamPolicy',
    'pubsub.topics.update',
    'recaptchaenterprise.keys.create',
    'recaptchaenterprise.keys.delete',
    'recaptchaenterprise.keys.get',
    'recaptchaenterprise.keys.list',
    'recaptchaenterprise.keys.update',
    'recaptchaenterprise.projectmetadata.get',
    'resourcemanager.projects.get',
    'resourcemanager.projects.getIamPolicy',
    'resourcemanager.projects.setIamPolicy',
    'run.jobs.create',
    'run.jobs.delete',
    'run.jobs.get',
    'run.jobs.getIamPolicy',
    'run.jobs.list',
    'run.jobs.setIamPolicy',
    'run.jobs.update',
    'run.operations.get',
    'run.operations.list',
    'run.services.create',
    'run.services.delete',
    'run.services.get',
    'run.services.getIamPolicy',
    'run.services.list',
    'run.services.setIamPolicy',
    'run.services.update',
    'secretmanager.locations.get',
    'secretmanager.locations.list',
    'secretmanager.secrets.create',
    'secretmanager.secrets.delete',
    'secretmanager.secrets.get',
    'secretmanager.secrets.getIamPolicy',
    'secretmanager.secrets.list',
    'secretmanager.secrets.setIamPolicy',
    'secretmanager.secrets.update',
    'secretmanager.versions.add',
    'secretmanager.versions.destroy',
    'secretmanager.versions.disable',
    'secretmanager.versions.enable',
    'secretmanager.versions.get',
    'secretmanager.versions.list',
    'servicenetworking.operations.get',
    'servicenetworking.operations.list',
    'servicenetworking.services.addPeering',
    'servicenetworking.services.addSubnetwork',
    'servicenetworking.services.deleteConnection',
    'servicenetworking.services.get',
    'servicenetworking.services.getConsumerConfig',
    'servicenetworking.services.updateConsumerConfig',
    'servicenetworking.services.use',
    'serviceusage.operations.get',
    'serviceusage.services.enable',
    'serviceusage.services.get',
    'serviceusage.services.list',
    'serviceusage.services.use',
    'storage.buckets.create',
    'storage.buckets.delete',
    'storage.buckets.enableObjectRetention',
    'storage.buckets.get',
    'storage.buckets.getIamPolicy',
    'storage.buckets.list',
    'storage.buckets.setIamPolicy',
    'storage.buckets.update',
})
ALLOWED_API_SERVICE_HINTS = frozenset({
    'accessapproval.googleapis.com',
    'accesscontextmanager.googleapis.com',
    'aiplatform.googleapis.com',
    'artifactregistry.googleapis.com',
    'bigquery.googleapis.com',
    'bigqueryconnection.googleapis.com',
    'bigquerydatapolicy.googleapis.com',
    'bigquerydatatransfer.googleapis.com',
    'bigquerymigration.googleapis.com',
    'bigqueryreservation.googleapis.com',
    'bigquerystorage.googleapis.com',
    'billingbudgets.googleapis.com',
    'binaryauthorization.googleapis.com',
    'certificatemanager.googleapis.com',
    'cloudasset.googleapis.com',
    'cloudbilling.googleapis.com',
    'cloudbuild.googleapis.com',
    'clouddeploy.googleapis.com',
    'cloudfunctions.googleapis.com',
    'cloudkms.googleapis.com',
    'cloudresourcemanager.googleapis.com',
    'cloudscheduler.googleapis.com',
    'cloudsql.googleapis.com',
    'cloudsupport.googleapis.com',
    'cloudtrace.googleapis.com',
    'compute.googleapis.com',
    'confidentialcomputing.googleapis.com',
    'container.googleapis.com',
    'containeranalysis.googleapis.com',
    'containerfilesystem.googleapis.com',
    'containerscanning.googleapis.com',
    'dataplex.googleapis.com',
    'datastore.googleapis.com',
    'dns.googleapis.com',
    'firebaserules.googleapis.com',
    'firestore.googleapis.com',
    'generativelanguage.googleapis.com',
    'gmail.googleapis.com',
    'iam.googleapis.com',
    'iamcredentials.googleapis.com',
    'iap.googleapis.com',
    'logging.googleapis.com',
    'monitoring.googleapis.com',
    'networkconnectivity.googleapis.com',
    'orgpolicy.googleapis.com',
    'oslogin.googleapis.com',
    'privilegedaccessmanager.googleapis.com',
    'pubsub.googleapis.com',
    'recaptchaenterprise.googleapis.com',
    'recommender.googleapis.com',
    'run.googleapis.com',
    'secretmanager.googleapis.com',
    'servicehealth.googleapis.com',
    'servicenetworking.googleapis.com',
    'serviceusage.googleapis.com',
    'sqladmin.googleapis.com',
    'storage.googleapis.com',
    'sts.googleapis.com',
})


def literal_pattern(values, token_characters):
    literals = "|".join(re.escape(value) for value in sorted(values, key=lambda value: (-len(value), value)))
    return re.compile(rf"(?<![{token_characters}])(?:{literals})(?![{token_characters}])")


PERMISSION_HINT_PATTERN = literal_pattern(ALLOWED_PERMISSION_HINTS, r"A-Za-z0-9_./-")
API_SERVICE_HINT_PATTERN = literal_pattern(ALLOWED_API_SERVICE_HINTS, r"A-Za-z0-9_.-")

# Only recognize these implied provider families in Terraform's structured
# address or HCL block context. Never infer one from free-form diagnostic text,
# filenames, source code, values, or arbitrary provider-supplied metadata.
FAMILY = r"(?P<family>google|cloudflare|kubernetes|helm)"
RESOURCE_TYPE = rf"(?P<resource_type>{FAMILY}_[A-Za-z0-9_]+)"
IDENTIFIER = r"[A-Za-z_][A-Za-z0-9_-]*"
INDEX = r'\[(?:[0-9]+|"(?:[^"\\\r\n]|\\(?:["\\/bfnrt]|u[0-9a-fA-F]{4}))*")\]'
ADDRESS_FAMILY = re.compile(
    rf"(?:module\.{IDENTIFIER}(?:{INDEX})?\.)*(?:data\.)?"
    rf"{RESOURCE_TYPE}\.{IDENTIFIER}(?:{INDEX})?"
)
BLOCK_FAMILY = re.compile(
    rf'(?:resource|data) "{RESOURCE_TYPE}" "{IDENTIFIER}"'
)
PROVIDER_FAMILY = re.compile(rf'provider "{FAMILY}"')


def structured_context(diag):
    # Metadata is optional and may be malformed. These matches stay private;
    # callers must reduce them to reviewed allowlist entries or fixed labels.
    snippet = diag.get("snippet")
    context = snippet.get("context") if isinstance(snippet, dict) else None
    matches = []
    for value, patterns in ((diag.get("address"), (ADDRESS_FAMILY,)),
                            (context, (BLOCK_FAMILY, PROVIDER_FAMILY))):
        if not isinstance(value, str) or len(value) > 4096:
            continue
        for pattern in patterns:
            match = pattern.fullmatch(value)
            if match:
                matches.append(match.groupdict())
    return matches


def provider_family(context):
    families = {match["family"] for match in context}
    return families.pop() if len(families) == 1 else "unknown"


def resource_type(context, allowed_types):
    kinds = {match["resource_type"] for match in context if "resource_type" in match}
    if len(kinds) == 1 and provider_family(context) != "unknown":
        kind = kinds.pop()
        if kind in allowed_types:
            return kind
    return "unknown"


def metadata_reason(context, allowed_types):
    if not context:
        return "missing_or_malformed"
    kinds = {match["resource_type"] for match in context if "resource_type" in match}
    if len(kinds) > 1 or provider_family(context) == "unknown":
        return "conflict"
    if not kinds:
        return "provider_only"
    return "approved" if kinds.pop() in allowed_types else "unapproved_type"


def categories(text):
    return {name for name, pattern in PATTERNS.items() if pattern.search(text)}


def read_private(path):
    # Bound the read itself, including if a file grows after it is opened.
    with Path(path).open("rb") as handle:
        data = handle.read(MAX_LOG_BYTES + 1)
    if len(data) > MAX_LOG_BYTES:
        raise ValueError("input too large")
    # Path/error details are never surfaced to the caller.
    return data.decode("utf-8", errors="replace")


def classify(json_log, stderr_log, exit_code):
    # Reuse the exact reviewed public-plan type allowlist, without invoking its
    # CLI. Load inside the caller's safe error boundary so a missing file cannot
    # expose its path through a traceback.
    allowed_types = frozenset(runpy.run_path(str(Path(__file__).with_name("public-plan-summary.py")))["TYPE_CATEGORY"])
    counts = collections.Counter()
    providers = collections.Counter()
    resources = collections.Counter()
    reasons = collections.Counter()
    allowed = set()
    permission_hints = set()
    api_hints = set()
    errors = malformed = unclassified = 0
    for line in json_log.splitlines():
        if not line.strip():
            continue
        try:
            record = json.loads(line)
        except (ValueError, TypeError, RecursionError):
            malformed += 1
            continue
        if not isinstance(record, dict):
            malformed += 1
            continue
        if record.get("type") != "diagnostic":
            continue
        diag = record.get("diagnostic")
        if not isinstance(diag, dict) or not isinstance(diag.get("severity"), str):
            malformed += 1
            continue
        if diag["severity"].lower() != "error":
            continue
        summary, detail = diag.get("summary", ""), diag.get("detail", "")
        if not isinstance(summary, str) or not isinstance(detail, str):
            malformed += 1
            continue
        errors += 1
        context = structured_context(diag)
        providers[provider_family(context)] += 1
        resources[resource_type(context, allowed_types)] += 1
        reasons[metadata_reason(context, allowed_types)] += 1
        text = summary + "\n" + detail
        found = categories(text)
        if not found:
            unclassified += 1
        counts.update(found)
        allowed.update(p.lower() for p in PERMISSION_PATTERN.findall(text) if p.lower() in ALLOWED_PERMISSIONS)
        permission_hints.update(PERMISSION_HINT_PATTERN.findall(text))
        api_hints.update(API_SERVICE_HINT_PATTERN.findall(text))

    # Unstructured stderr can contain warnings or provider chatter. Its fixed
    # labels are possible hints only and are suppressed for successful plans.
    has_stderr = bool(stderr_log.strip())
    stderr_hints = categories(stderr_log) if exit_code != 0 and has_stderr else set()
    return {
        "exit_code": exit_code,
        "diagnostic_errors": errors,
        "diagnostic_categories": dict(sorted(counts.items())),
        "diagnostic_provider_families": dict(sorted(providers.items())),
        "diagnostic_resource_types": dict(sorted(resources.items())),
        "diagnostic_metadata_reasons": dict(sorted(reasons.items())),
        "allowlisted_permissions": sorted(allowed),
        "permission_hints": sorted(permission_hints),
        "api_service_hints": sorted(api_hints),
        "unclassified_errors": unclassified,
        "malformed_lines": malformed,
        "stderr_present": has_stderr,
        "stderr_hints": sorted(stderr_hints),
        "stderr_unclassified": exit_code != 0 and has_stderr and not stderr_hints,
        "diagnostics_missing": exit_code != 0 and errors == 0,
    }


class SafeArgumentParser(argparse.ArgumentParser):
    def error(self, message):
        # argparse's default error can echo an arbitrary argument value.
        self.exit(2, "Invalid Terraform diagnostic classifier arguments\n")


def main():
    parser = SafeArgumentParser(description=__doc__)
    parser.add_argument("--json-log", required=True)
    parser.add_argument("--stderr-log", required=True)
    parser.add_argument("--exit-code", required=True, type=int)
    args = parser.parse_args()
    try:
        if not 0 <= args.exit_code <= 255:
            raise ValueError("invalid exit code")
        report = classify(read_private(args.json_log), read_private(args.stderr_log), args.exit_code)
    except (OSError, ValueError):
        print("Unable to classify Terraform diagnostics safely", file=sys.stderr)
        return 2
    print(json.dumps(report, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
