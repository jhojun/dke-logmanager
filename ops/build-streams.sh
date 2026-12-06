#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "$0")/.."
rev=$(cat pipeline/streams/pom.xml pipeline/streams/src/main/java/dke/logs/LogStreams.java | sha256sum | cut -c1-16)
cache=${DKE_ASSETS_DIR:-$HOME/.cache/dke-logmanager/assets}
dest="$cache/streams/$rev"
mkdir -p "$dest"
mvn -B -ntp -f pipeline/streams/pom.xml package dependency:copy-dependencies -DincludeScope=runtime -DoutputDirectory="$dest"
cp pipeline/streams/target/log-streams-1.0.jar "$dest/"
