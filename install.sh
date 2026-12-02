#!/bin/sh
# Cai netmon: sudo sh install.sh
set -e
cd "$(dirname "$0")"
install -d /opt/netmon /etc/netmon
install -m 755 netmon.py /opt/netmon/netmon.py
[ -f /etc/netmon/config.json ] || install -m 644 config.example.json /etc/netmon/config.json
install -m 644 netmon.service /etc/systemd/system/netmon.service
[ -f /etc/netmon/tsguard.nft ] || install -m 644 tsguard.nft /etc/netmon/tsguard.nft
install -m 644 netmon-tsguard.service /etc/systemd/system/netmon-tsguard.service
ln -sf /opt/netmon/netmon.py /usr/local/bin/netmon
install -m 644 90-netmon-tcp.conf /etc/sysctl.d/90-netmon-tcp.conf
sysctl -q -p /etc/sysctl.d/90-netmon-tcp.conf
systemctl daemon-reload
systemctl enable --now netmon-tsguard
systemctl enable --now netmon
systemctl restart netmon
sleep 3
systemctl --no-pager --lines=5 status netmon || true
echo "Web: http://127.0.0.1:666"
