#!/bin/sh

set -eu

export LC_ALL=C

status=$(timedatectl show \
    --property=NTPSynchronized --value)

case "$status" in
    yes)
        echo "SYNCHRONIZED"
        ;;
    no)
        echo "NOT_SYNCHRONIZED"
        ;;
    *)
        echo "Unexpected synchronization status" >&2
        exit 2
        ;;
esac
