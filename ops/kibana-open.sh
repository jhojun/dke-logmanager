#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "$0")/.."
port=${1:-15601}
[[ $port =~ ^[0-9]+$ ]] && (( port >= 1024 && port <= 65535 ))
echo "http://127.0.0.1:$port/app/dashboards#/view/dke-operations"
echo "읽기 전용 사용자 dke_dashboard"
if [[ -t 1 ]]; then
  echo "읽기 전용 로그인 암호 (현재 터미널)"
  kubectl -n dke-logmanager get secret kibana-service-keys -o 'jsonpath={.data.viewer}' | base64 -d
  echo
fi
exec kubectl -n dke-logmanager port-forward --address 127.0.0.1 svc/kibana "$port:5601"
