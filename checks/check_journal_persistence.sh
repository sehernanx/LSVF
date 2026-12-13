#!/bin/sh

set -eu

export LC_ALL=C

if ! systemctl is-active --quiet systemd-journald.service
then
    echo "NON_COMPLIANT"
    exit 0
fi

if [ ! -d /var/log/journal ]; then
    echo "NON_COMPLIANT"
    exit 0
fi

boots=$(journalctl \
    --directory=/var/log/journal \
    --list-boots --no-pager)

if printf '%s\n' "$boots" |
    grep -Eq '^[[:space:]]*-?[0-9]+[[:space:]]+[[:xdigit:]]{32}[[:space:]]'
then
    echo "COMPLIANT"
else
    echo "NON_COMPLIANT"
fi
