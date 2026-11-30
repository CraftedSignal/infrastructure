#!/usr/bin/env bash
# Propagates workflow-tool versions from the Dependabot-tracked Dockerfiles
# under .github/docker/ into workflows that pin the same versions.
# Runtime image updates are tracked directly in their Kubernetes/Helm source
# directories by Dependabot and deliberately do not pass through this script.
# CI runs this on every PR touching those files (.github/workflows/sync-version-pins.yml);
# run it locally after editing a tracking Dockerfile by hand.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"

tracked_tag() {
  sed -n 's/^FROM [^:]*://p' ".github/docker/$1/Dockerfile"
}

HELM="$(tracked_tag helm)"
TERRAFORM="$(tracked_tag terraform)"

# Workflow tool pins: Dependabot bumps action refs but not `with:` inputs or env vars.
perl -pi -e "s|version: 'v[0-9][^']*'|version: 'v$HELM'|g" .github/workflows/deploy-app.yml
perl -pi -e "s|(TF_VERSION: \")[^\"]+|\${1}$TERRAFORM|" .github/workflows/deploy-infra.yml
git --no-pager diff --stat -- .github/workflows
