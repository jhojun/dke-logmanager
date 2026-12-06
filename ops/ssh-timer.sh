#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "$0")"
test -r "$HOME/.config/dke-logmanager/ssh-watch.env"
install -D -m 755 ssh_watch.py "$HOME/.local/share/dke-logmanager/bin/ssh_watch.py"
loginctl enable-linger "$(id -un)"
install -d -m 700 "$HOME/.config/systemd/user"
install -m 644 systemd/dke-ssh-watch.service systemd/dke-ssh-watch.timer "$HOME/.config/systemd/user/"
systemctl --user daemon-reload
systemctl --user enable --now dke-ssh-watch.timer
systemctl --user start dke-ssh-watch.service
systemctl --user list-timers dke-ssh-watch.timer --no-pager
