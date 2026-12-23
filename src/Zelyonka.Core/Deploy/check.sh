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
if [ "$#" -ne 3 ]; then
    # Optional dependency of a separate Telemost guest. No changes to the peer.
    test "$#" -eq 6 && test "$kind" = rtc && test "$port" = 0 || exit 37
    case "$4" in *[!0-9a-f]*|'') exit 37 ;; esac
    test "${#4}" = 32 || exit 37
    wire=zv$(printf '%s' "$4" | cut -c 1-13)
    folder=/etc/zelyonka-vpr/$wire
    test -d "$folder" && test ! -L "$folder" && test "$(stat -c '%u:%a' "$folder")" = 0:700 || exit 37
    for file in owner unit config; do
        test -f "$folder/$file" && test ! -L "$folder/$file" || exit 37
    done
    test "$(cat "$folder/owner")" = "$4" || exit 37
    test "$(sha256sum "$folder/config" | cut -d' ' -f1)" = "$6" || exit 37
    test "$(systemctl show -p FragmentPath --value "$wire.service")" = "/etc/systemd/system/$wire.service" || exit 37
    cmp -s "$folder/unit" "/etc/systemd/system/$wire.service" || exit 37
    systemctl is-active --quiet "$wire.service" || exit 37
    test "$(cat "/sys/class/net/$wire/ifalias")" = "zelyonka-$wire" || exit 37
    test "$(wg show "$wire" listen-port)" = "$5" || exit 37
fi
missing=''
conflict() {
    # Inspect only local listeners on this host. Never try connecting to a port.
    candidate=$port
    for step in 1 2 3 4 5 6 7 8 9 10 11 12; do
        candidate=$((candidate+1))
        if [ "$candidate" -gt 65535 ]; then candidate=51820; fi
        occupied=$(ss -H "$1" "sport = :$candidate") || exit 17
        if [ -z "$occupied" ]; then
            printf 'suggest=%s\n' "$candidate"
            break
        fi
    done
    exit 18
}
need() {
    if ! command -v "$1" >/dev/null 2>&1; then missing="$missing $2"; fi
}
if [ "$kind" != rtc ]; then
    command -v ip >/dev/null && command -v ss >/dev/null || exit 17
    used=$(ss -H -uan "sport = :$port") || exit 17
    test -z "$used" || conflict -uan
    test -n "$(ip -4 route show default)" || exit 19
    printf 'forward=%s\n' "$(cat /proc/sys/net/ipv4/ip_forward)"
    routes=$(ip -o -4 route show table all) || exit 17
    addresses=$(ip -o -4 addr show) || exit 17
    printf '%s\n' "$routes" | awk '$1~/^[0-9]+\./{print "route="$1} $1~/^(local|broadcast|blackhole|unreachable|prohibit|throw|anycast|unicast|multicast)$/ && $2~/^[0-9]+\./{print "route="$2}'
    printf '%s\n' "$addresses" | awk '$3=="inet"{print "route="$4}'
    need iptables iptables
@NFT_PROBE@
    if command -v iptables >/dev/null; then
        iptables -w 4 -S FORWARD 2>/dev/null | grep -q '^-P FORWARD DROP' && echo 'filter=drop' || true
    fi
    if [ "$kind" = awg ]; then
        test -c /dev/net/tun || exit 20
    else
        need wg wireguard-tools
    fi
elif [ "$port" -ne 0 ]; then
    command -v ss >/dev/null || exit 17
    used=$(ss -H -ltn "sport = :$port") || exit 17
    test -z "$used" || conflict -ltn
fi
if ! /usr/bin/python3 -I -c 'import fcntl, http.client, ipaddress, json, tempfile' >/dev/null 2>&1; then
    missing="$missing python3"
fi
printf 'packages=%s\n' "$missing"
if command -v ufw >/dev/null && ufw status 2>/dev/null | grep -q '^Status: active'; then echo 'firewall=ufw'; fi
if systemctl is-active --quiet firewalld; then echo 'firewall=firewalld'; fi
if systemctl is-active --quiet docker; then echo 'docker=yes'; fi
if systemctl is-active --quiet x-ui || systemctl is-active --quiet 3x-ui; then echo 'panel=yes'; fi
echo 'zv=checked'
