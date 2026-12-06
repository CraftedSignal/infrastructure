#!/usr/bin/env bash
set -euo pipefail

if [[ $# != 1 ]]; then
  echo "Usage: POSTGRES_PORT=ISOLATED_LOCAL_PORT $0 PREPARED_DIRECTORY" >&2
  exit 2
fi
: "${POSTGRES_PORT:?Start a dedicated local UTF8 PostgreSQL test instance first}"
if [[ ${POSTGRES_SEEDS:-127.0.0.1} != 127.0.0.1 || $POSTGRES_PORT == 5432 ]]; then
  echo 'Verification requires a dedicated local PostgreSQL instance on a non-default port' >&2
  exit 2
fi
export POSTGRES_SEEDS=127.0.0.1
export GOTOOLCHAIN=go1.26.11
source_dir=$(cd "$1" && pwd)
cd "$source_dir/sdk"
go test ./internal -run '^(TestHeartBeat_AfterCloseDoesNotSend|TestActivityCompletionDoesNotCancelInflightHeartbeat)$' -count=1
go test ./internal -run '^TestTaskHandlersTestSuite$/TestActivityExecutionDeadline$' -count=1
go vet ./internal
cd "$source_dir/server"
go test -tags test_dep ./service/history/queues ./common/rpc/interceptor ./common/contextutil ./common/persistence/sql/sqlplugin/postgresql -count=1
go test -tags test_dep ./common/persistence/tests \
  -run 'Test(PQ|PGX|PGXSP)/(TestNamespaceConflictDoesNotAbortTransaction|TestNamespaceNonConflictErrorsRemainErrors|TestPostgreSQLNamespaceSuite|TestPostgreSQLMetadataPersistenceSuiteV2)' -count=1
