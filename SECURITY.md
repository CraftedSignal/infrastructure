# Security policy

Report suspected vulnerabilities privately through [GitHub private vulnerability reporting](https://github.com/CraftedSignal/infrastructure/security/advisories/new). If that option is unavailable, email [hello@craftedsignal.io](mailto:hello@craftedsignal.io) with the subject “Infrastructure security report”. Do not put vulnerabilities, credentials, customer information, Terraform state, plan files, or production logs in public issues or pull requests.

Include the affected commit, a description of the impact, and a minimal reproduction using synthetic data. Never test against CraftedSignal services or other users' infrastructure without separate written authorization. This policy does not authorize production testing.

Security fixes target the current `main` branch. Older snapshots and forks are not maintained. Please coordinate disclosure with the maintainers so affected deployments can be assessed and patched before details become public.

This repository contains infrastructure source and deployment automation. Public source is not a grant of access to CraftedSignal infrastructure or a promise that an example configuration is suitable for another deployment. Follow the [repository security controls](docs/repository-security.md) when changing CI or release automation.

GitHub Actions secret masking is a best-effort safeguard, not a guarantee that credentials can never appear in logs. Transformed, encoded, truncated, or derived values may not be masked, and actions or tools can emit sensitive data in unexpected ways. CI checks reject several common unsafe patterns, including shell tracing, direct secret interpolation in shell scripts, environment dumps, and printing secret-backed variables; these checks cannot prove arbitrary workflow behavior safe. Prefer short-lived OIDC credentials, avoid exposing secrets to untrusted code, do not enable Actions debug logging in secret-bearing jobs, and mask generated sensitive values before any output that could contain them.
