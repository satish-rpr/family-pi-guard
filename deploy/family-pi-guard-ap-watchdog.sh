#!/bin/bash
# Family Pi Guard AP watchdog: recover wlan0 if the Broadcom firmware
# hangs (interface DOWN / address lost while hostapd still runs).
IFACE=wlan0
ADDR=192.168.50.1/24

healthy() {
  local state
  state=$(cat /sys/class/net/$IFACE/operstate 2>/dev/null || echo missing)
  [ "$state" = "up" ] && ip -4 addr show dev $IFACE 2>/dev/null | grep -q "inet $ADDR" && systemctl is-active --quiet hostapd
}

if healthy; then
  exit 0
fi

LOG=/var/log/fpg-ap-hang.log
logger -t fpg-ap-watchdog "wlan0 unhealthy; restarting kids-net + hostapd"
echo "$(date -Is) unhealthy -> restarting kids-net + hostapd" >> $LOG
systemctl restart kids-net
systemctl restart hostapd
sleep 3

if healthy; then
  logger -t fpg-ap-watchdog "AP recovered"
  echo "$(date -Is) AP recovered" >> $LOG
else
  logger -t fpg-ap-watchdog "AP recovery FAILED"
  echo "$(date -Is) AP recovery FAILED" >> $LOG
fi
