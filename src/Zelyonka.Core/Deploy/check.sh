#!/bin/sh
set -eu
export LC_ALL=C PATH=/usr/sbin:/usr/bin:/sbin:/bin
unit=$1
kind=$2
port=$3
[ "$(id -u)" = 0 ] || exit 11
test -r /etc/os-release && test -d /run/systemd/system && command -v systemctl >/dev/null || exit 12
os=$(sed -n 's/^ID=//p' /etc/os-release | tr -d '"')
ver=$(sed -n 's/^VERSION_ID=//p' /etc/os-release | tr -d '"')
case "$os:$ver" in debian:12|debian:13|ubuntu:22.04|ubuntu:24.04|ubuntu:26.04) ;; *) exit 12 ;; esac
[ "$(uname -m)" = x86_64 ] || exit 13
printf 'platform=%s %s\n' "$os" "$ver"
test ! -L /etc/zelyonka-vpr && test ! -e "/etc/zelyonka-vpr/$unit" && test ! -L "/etc/zelyonka-vpr/$unit" || exit 14
test ! -e "/etc/systemd/system/$unit.service" && test ! -L "/etc/systemd/system/$unit.service" || exit 14
test ! -e "/sys/class/net/$unit" || exit 14
test "$(systemctl show -p LoadState --value "$unit.service" 2>/dev/null || true)" = not-found || exit 14
[ "$(df -Pk /etc | awk 'END{print $4}')" -ge 180000 ] || exit 15
command -v tar >/dev/null && command -v sha256sum >/dev/null && command -v flock >/dev/null || exit 16
missing=''
need() {
    if ! command -v "$1" >/dev/null 2>&1; then missing="$missing $2"; fi
}
if [ "$kind" != rtc ]; then
    command -v ip >/dev/null && command -v ss >/dev/null || exit 17
    used=$(ss -H -lun "sport = :$port") || exit 17
    test -z "$used" || exit 18
    test -n "$(ip -4 route show default)" || exit 19
    printf 'forward=%s\n' "$(cat /proc/sys/net/ipv4/ip_forward)"
    ip -o -4 route show table all | awk '$1~/^[0-9]+\./{print "route="$1}'
    ip -o -4 addr show | awk '{print "route="$4}'
    need iptables iptables
    if [ "$kind" = awg ]; then
        test -c /dev/net/tun || exit 20
        need python3 python3-minimal
    else
        need wg wireguard-tools
    fi
elif [ "$port" -ne 0 ]; then
    command -v ss >/dev/null || exit 17
    used=$(ss -H -ltn "sport = :$port") || exit 17
    test -z "$used" || exit 18
fi
printf 'packages=%s\n' "$missing"
if command -v ufw >/dev/null && ufw status 2>/dev/null | grep -q '^Status: active'; then echo 'firewall=ufw'; fi
if systemctl is-active --quiet firewalld; then echo 'firewall=firewalld'; fi
if systemctl is-active --quiet docker; then echo 'docker=yes'; fi
echo 'zv=checked'
