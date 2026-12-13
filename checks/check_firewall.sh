#!/bin/sh

set -eu

if [ ! -x /usr/sbin/ufw ]; then
    echo "NOT_INSTALLED"
    exit 0
fi

export LC_ALL=C

status=$(/usr/sbin/ufw status)

case "$status" in
    "Status: active"*)
        echo "ACTIVE"
        ;;
    "Status: inactive"*)
        echo "INACTIVE"
        ;;
    *)
        echo "Unexpected UFW status" >&2
        exit 2
        ;;
esac
