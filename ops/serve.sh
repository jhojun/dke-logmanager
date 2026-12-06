#!/usr/bin/env bash
set -euo pipefail
exec kubectl -n dke-logmanager port-forward --address 127.0.0.1 service/api "${1:-18080}:8000"
