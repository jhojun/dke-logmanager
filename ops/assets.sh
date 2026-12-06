#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "$0")/.."
cache=${DKE_ASSETS_DIR:-$HOME/.cache/dke-logmanager/assets}
mkdir -p "$cache/models" "$cache/wheelhouse"
fetch() {
  local name=$1 url=$2 expected=$3 path="$cache/models/$1"
  if [[ -f $path ]] && echo "$expected  $path" | sha256sum -c --status; then return; fi
  curl --fail --location --retry 4 --retry-all-errors --continue-at - --silent --show-error -o "$path.part" "$url"
  echo "$expected  $path.part" | sha256sum -c --status
  mv "$path.part" "$path"
}
e5=https://huggingface.co/intfloat/multilingual-e5-small/resolve/614241f622f53c4eeff9890bdc4f31cfecc418b3
fetch model.onnx "$e5/onnx/model.onnx" ca456c06b3a9505ddfd9131408916dd79290368331e7d76bb621f1cba6bc8665 &
a=$!
fetch tokenizer.json "$e5/onnx/tokenizer.json" 0b44a9d7b51c3c62626640cda0e2c2f70fdacdc25bbbd68038369d14ebdf4c39 &
b=$!
wait "$a"; wait "$b"
python3 -m pip download --disable-pip-version-check --only-binary=:all: --require-hashes -r requirements.lock --dest "$cache/wheelhouse" >/dev/null
