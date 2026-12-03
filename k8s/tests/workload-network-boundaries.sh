#!/usr/bin/env bash
set -euo pipefail
# Install Python dependencies from requirements-network.txt; Helm is also required.
repo_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
python3 "$repo_root/k8s/tests/workload_network_test.py"
