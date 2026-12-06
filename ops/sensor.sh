#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "$0")/.."
k=(kubectl -n dke-logmanager)
"${k[@]}" create configmap sensor-code --from-file=dke_logmanager/sensor.py --dry-run=client -o yaml | "${k[@]}" apply -f -
"${k[@]}" apply -f ops/sensor.yaml
"${k[@]}" patch ds sensor --type merge -p "{\"spec\":{\"template\":{\"metadata\":{\"annotations\":{\"dke-content\":\"$(sha256sum dke_logmanager/sensor.py | cut -c1-16)\"}}}}}"
