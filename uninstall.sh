#!/bin/sh
# Go netmon: sudo sh uninstall.sh   (giu lai /etc/netmon/config.json)
systemctl disable --now netmon 2>/dev/null
rm -f /etc/systemd/system/netmon.service /usr/local/bin/netmon
rm -rf /opt/netmon
systemctl daemon-reload
echo "Da go netmon."
