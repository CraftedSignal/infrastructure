-- Repair and preserve worker access after migrations create new relations.
-- Run this as the app IAM database role; that role owns migrated tables and
-- is therefore the only non-admin principal that can set the correct default
-- privileges for future migrations.
\set ON_ERROR_STOP on

BEGIN;

GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public
  TO "craftedsignal-worker@craftedsignal-prod.iam";
GRANT USAGE, SELECT, UPDATE ON ALL SEQUENCES IN SCHEMA public
  TO "craftedsignal-worker@craftedsignal-prod.iam";

ALTER DEFAULT PRIVILEGES IN SCHEMA public
  GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES
  TO "craftedsignal-worker@craftedsignal-prod.iam";
ALTER DEFAULT PRIVILEGES IN SCHEMA public
  GRANT USAGE, SELECT, UPDATE ON SEQUENCES
  TO "craftedsignal-worker@craftedsignal-prod.iam";

COMMIT;

SELECT has_table_privilege(
  'craftedsignal-worker@craftedsignal-prod.iam',
  'public.guides',
  'SELECT'
) AS worker_can_select_guides;
