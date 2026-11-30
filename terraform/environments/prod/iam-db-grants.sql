-- Grants required after `terraform apply` creates the IAM DB users.
--
-- Run this via:
--   gcloud sql connect craftedsignal-prod --database=craftedsignal --user=postgres --project=craftedsignal-prod
--   \i iam-db-grants.sql
--
-- IAM users (created by terraform, for_each iam_service_accounts):
--   "craftedsignal-app@craftedsignal-prod.iam"
--   "craftedsignal-worker@craftedsignal-prod.iam"
--
-- The service accounts authenticate with OAuth tokens (no password), so
-- the only thing left is schema-level authorization inside each database.

\c craftedsignal

GRANT USAGE ON SCHEMA public TO "craftedsignal-app@craftedsignal-prod.iam";
GRANT USAGE ON SCHEMA public TO "craftedsignal-worker@craftedsignal-prod.iam";

GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public
  TO "craftedsignal-app@craftedsignal-prod.iam";
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public
  TO "craftedsignal-worker@craftedsignal-prod.iam";

GRANT USAGE, SELECT, UPDATE ON ALL SEQUENCES IN SCHEMA public
  TO "craftedsignal-app@craftedsignal-prod.iam";
GRANT USAGE, SELECT, UPDATE ON ALL SEQUENCES IN SCHEMA public
  TO "craftedsignal-worker@craftedsignal-prod.iam";

-- The app runs schema migrations on boot, so it needs CREATE on the
-- public schema (otherwise pgx fails with "permission denied for schema
-- public" before reaching readiness).
GRANT CREATE ON SCHEMA public TO "craftedsignal-app@craftedsignal-prod.iam";
GRANT CREATE ON SCHEMA public TO "craftedsignal-worker@craftedsignal-prod.iam";

-- Future tables/sequences created by migrations inherit the same grants.
-- Migrations run as the app IAM role, so defaults must be attached to that
-- role rather than to whichever administrator happens to bootstrap grants.
ALTER DEFAULT PRIVILEGES FOR ROLE "craftedsignal-app@craftedsignal-prod.iam" IN SCHEMA public
  GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES
  TO "craftedsignal-app@craftedsignal-prod.iam";
ALTER DEFAULT PRIVILEGES FOR ROLE "craftedsignal-app@craftedsignal-prod.iam" IN SCHEMA public
  GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES
  TO "craftedsignal-worker@craftedsignal-prod.iam";
ALTER DEFAULT PRIVILEGES FOR ROLE "craftedsignal-app@craftedsignal-prod.iam" IN SCHEMA public
  GRANT USAGE, SELECT, UPDATE ON SEQUENCES
  TO "craftedsignal-app@craftedsignal-prod.iam";
ALTER DEFAULT PRIVILEGES FOR ROLE "craftedsignal-app@craftedsignal-prod.iam" IN SCHEMA public
  GRANT USAGE, SELECT, UPDATE ON SEQUENCES
  TO "craftedsignal-worker@craftedsignal-prod.iam";
