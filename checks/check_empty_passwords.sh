#!/bin/sh

set -eu

if [ "$#" -ne 0 ]; then
    exit 2
fi

exec /usr/bin/awk -F: '
    $2 == "" {count++}
    END {print count+0}
' /etc/shadow
