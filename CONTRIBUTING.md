# Contributing

This repository shares CraftedSignal's infrastructure source. Pull request creation is restricted to collaborators with write access. Maintainers can continue to use Dependabot and approved release automation. For a proposed change, open a concise issue describing the problem first; do not include deployment credentials or sensitive operational details. Report security issues through [SECURITY.md](SECURITY.md).

Collaborators should work on a branch and submit a pull request for review. Explain the resulting behavior, operational impact, and verification. Keep production identifiers, credentials, personal data, Terraform state and plan files, local configuration, and raw security reports out of commits and review attachments. Use synthetic values in examples and tests.

Run the local regression checks from the repository root:

```sh
ruby -e 'Dir[".github/tests/*_test.rb"].sort.each { |file| require File.expand_path(file) }'
python3 -m unittest discover -s .github/tests -p '*_test.py'
python3 -m unittest discover -s .github/tests -p 'test_*.py'
terraform fmt -check -recursive terraform
```

Run the relevant Terraform module tests and validation for Terraform changes. These regression checks do not replace a reviewed deployment plan. Pull request CI runs without cloud access or repository secrets; do not add cloud planning or deployment to the pull request path.

Changes to workflows, repository policy, deployment pins, or IAM need particular care. Pin external actions to full commit SHAs, disable checkout credential persistence, use read-only default permissions, and keep authenticated deployment jobs bound to trusted `main` source. Update the repository policy and its tests when adding an action. See [the repository security controls](docs/repository-security.md) for the trust model and staged settings.

Contributions are made under the repository's existing [GNU Affero General Public License v3.0](LICENSE). Include attribution for third-party code and retain applicable notices.
