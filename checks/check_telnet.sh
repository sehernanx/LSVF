#!/bin/sh

set -eu

for service in telnet.socket telnet.service \
               inetd.service xinetd.service
do
    if systemctl is-active --quiet "$service"; then
        echo "NON_COMPLIANT"
        exit 0
    fi

    if systemctl is-enabled --quiet "$service"; then
        echo "NON_COMPLIANT"
        exit 0
    fi
done

listeners=$(ss -H -lnt 'sport = :23')

if [ -n "$listeners" ]; then
    echo "NON_COMPLIANT"
else
    echo "COMPLIANT"
fi
