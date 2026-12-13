# GKE security maintenance

Use the current regional server configuration and the official
[GKE security bulletins](https://cloud.google.com/kubernetes-engine/docs/security-bulletins)
to choose a supported patch on the cluster's current minor version. A patch
from a newer release channel on the same minor version is supported. Preserve
the release channel and record the operation before monitoring workloads.

`deny-garbage-collector-proxy.yaml` in `k8s/security` contains Google's
GCP-2026-095 temporary mitigation for Autopilot. Server-dry-run it before apply.
It intentionally targets only Pod and Service proxy CONNECT requests from the
garbage collector/controller identity. Autopilot rejects Node proxy rules.
Keep it until a control-plane patch listed in that bulletin is installed.

`autoprovisioning-restrictions.yaml` enables the GCP-2026-097 service-account
attachment check without an approved-service-account bypass. Audit current
ComputeClass service-account fields and the callers' `iam.serviceAccounts.actAs`
permissions first. Compare all existing autoscaling defaults before and after.
Autopilot rejects attempts to replay its managed autoscaling defaults; use only
the restriction field as documented by Google. If the installed control plane
rejects that restriction, upgrade to a supported patched version and retry the
documented operation once. Do not remove Autopilot safeguards or broaden IAM to
work around an API rejection.

Do not acknowledge retained notification payloads until the installed versions,
manual mitigation, and workload health have been verified and recorded in the
private incident record. Keep payloads and diagnostic exports outside source.
