#!/bin/sh

set -eu

if [ ! -e /sys/module/apparmor/parameters/enabled ]; then
    echo "NOT_AVAILABLE"
    exit 0
fi

enabled=$(cat /sys/module/apparmor/parameters/enabled)

if [ "$enabled" = "Y" ] &&
   systemctl is-active --quiet apparmor.service &&
   systemctl is-enabled --quiet apparmor.service
then
    echo "COMPLIANT"
else
    echo "NON_COMPLIANT"
fi
