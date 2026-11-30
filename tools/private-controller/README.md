# Candidate source check for a future private controller

This directory contains a **candidate component, not a deployment controller**.
Nothing here changes GitHub settings, cloud trust, credentials, or production.
There are no deploy workflows in this directory. The existing private execution
path must remain intact until the complete migration and recovery procedures in
`docs/repository-security.md` have been verified.

`verify_source.py FULL_SOURCE_SHA` checks the live GitHub API before emitting
the SHA on standard output. It pins the source repository and organization
numeric IDs and name, requires the repository to be public and its default branch
to be `main`, accepts only the current main commit, requires successful results
for the five named GitHub Actions checks from the GitHub Actions app, and checks
the main tip again after collecting all check-run pages. A pending matching
check, API failure, missing check, wrong identity, or changed tip fails closed.
Python 3 and an authenticated `gh` client with read access to the repository's
metadata and checks are required. No cloud credentials are needed.

Run the unit tests with:

```sh
python3 -m unittest discover -s tools/private-controller -p 'test_*.py'
```

## Trust limitations and integration requirements

This check is **necessary but insufficient** for privileged execution. In
particular, successful GitHub Actions check names do not prove source review:
a source change can modify workflows or create matching check names. A reviewed,
actively enforced source protection policy with no bypass, independent code
owner review, and an auditable reviewed merge remain separate prerequisites.
The script does not validate rulesets, reviews, GitHub audit history, the check
workflow path, or cloud federation. Nor does it reserve the source branch: main
can advance after the check, so every execution must use the exact returned SHA,
not resolve `main` again. A controller must decide and enforce its policy for
changes to main while jobs are running.

This file in the source repository is not a trusted runtime dependency. Before
use it must be independently reviewed and incorporated into the protected
private controller repository; the controller must run its own pinned copy
before source checkout and before any cloud authentication. Never execute a
copy fetched from the commit being evaluated. Bind the returned SHA to the
checkout, local actions, release metadata, image labels, and every job that
requests credentials. Revalidate the source policy and job inputs at each
privileged boundary; do not pass an untrusted branch name as the ref.

The current hard-coded public-visibility requirement intentionally prevents
private source staging. Any separate private-source rehearsal must use an
independently reviewed test-only configuration and must not provide production
cloud credentials. Do not weaken the production controller to make that
rehearsal pass. Source publication alone does not establish that private
controller runners can start.

This component does not serialize workflows. All production mutations need
one non-canceling controller-side serialization boundary, including Terraform,
application, Threat Bot and KMS jobs; groups in separate repositories do not
coordinate. The controller still needs its own private identity and runner,
workflow-specific narrowly scoped GCP federation and VPC Service Controls,
secret migration, source-to-controller dispatch design, all operational
workflows, rollback path, private evidence, and live end-to-end drills. See the
migration acceptance criteria in `docs/repository-security.md`.
