#!/bin/sh

set -eu

if systemctl is-active --quiet auditd.service &&
   systemctl is-enabled --quiet auditd.service
then
    echo "COMPLIANT"
else
    echo "NON_COMPLIANT"
fi
