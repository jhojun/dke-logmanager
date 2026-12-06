#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "$0")/.."
cache=${DKE_ASSETS_DIR:-$HOME/.cache/dke-logmanager/assets}
mkdir -p "$cache/discord-wheels"
python3 -m pip download --disable-pip-version-check --only-binary=:all: --require-hashes -r ops/discord.lock --dest "$cache/discord-wheels"
