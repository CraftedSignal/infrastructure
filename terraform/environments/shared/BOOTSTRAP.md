# Organization IAM bootstrap

Google Cloud only allows `roles/orgpolicy.policyAdmin` on an organization. It
cannot be granted by the production project stack, and the production
Terraform service account must not grant the role to itself.

Run the checked-in bootstrap once with a human/root identity that has:

- `roles/resourcemanager.organizationAdmin` on the organization;
- `roles/resourcemanager.tagAdmin` on the organization; and
- `roles/resourcemanager.tagUser` on the organization or the created tag.

```sh
ORG_ID=YOUR_ORGANIZATION_ID \
PROD_PROJECT_ID=craftedsignal-prod \
./bootstrap-prod-org-policy-access.sh
```

The script creates the organization tag `org-policy-scope=prod`, attaches it
to the production project, and grants the production Terraform service account
Organization Policy Administrator only when the target resource matches that
tag. It is idempotent and is deliberately outside the ordinary GitHub Actions
identity boundary.
