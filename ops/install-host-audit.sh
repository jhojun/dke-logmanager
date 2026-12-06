#!/usr/bin/env bash
set -euo pipefail
umask 077
inventory=$(realpath -- "${1:?Supply a path to your Ansible inventory}")
cd -- "$(dirname -- "$0")"
export ANSIBLE_HOST_KEY_CHECKING=True
export ANSIBLE_LOG_PATH="$HOME/.cache/dke-logmanager/downloads/host-audit-install.log"
cache="$HOME/.cache/dke-logmanager/downloads"
mkdir -p "$cache"
pkg=auditbeat-9.5.7-linux-x86_64
if [[ ! -f "$cache/$pkg.tar.gz" ]]; then
  curl -fsSL --retry 2 -o "$cache/$pkg.tar.gz" "https://artifacts.elastic.co/downloads/beats/auditbeat/$pkg.tar.gz"
fi
echo "c5163813cb766b8fbb37e0697b8b3ded08a59a4dfa05ad0d9d5d1d49d0204f0373f4a6c21b7dbeccd8573c5e6c7840450350f5fc5c0668ea26506d4bb8477360  $cache/$pkg.tar.gz" | sha512sum --check --status
tar -xOf "$cache/$pkg.tar.gz" "$pkg/auditbeat" > "$cache/pinned-auditbeat.ready"
chmod 0755 "$cache/pinned-auditbeat.ready"
mv "$cache/pinned-auditbeat.ready" "$cache/pinned-auditbeat"
exec ansible-playbook -f 4 -i "$inventory" --ask-become-pass host-audit.yml
