#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "$0")/.."
python3 ops/init_credentials.py
kubectl -n dke-logmanager apply -f ops/storage.yaml
