#!/bin/sh
set -eu
participant=${1:-labuser}
case "$participant" in *[!a-z0-9]*|'') exit 2;; esac
if ! id "$participant" >/dev/null 2>&1; then
  useradd --create-home --shell /bin/bash "$participant"
  printf '%s:lab-password\n' "$participant" | chpasswd
fi
for attempt in 1 2 3 4 5 6; do
  sshpass -p incorrect ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o PreferredAuthentications=password -o PubkeyAuthentication=no "$participant@127.0.0.1" true || true
done
sshpass -p lab-password ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null "$participant@127.0.0.1" true
