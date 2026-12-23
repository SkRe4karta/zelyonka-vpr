#!/bin/sh
set -eu
export PATH=/usr/sbin:/usr/bin:/sbin:/bin
unit=@UNIT@
net=@NET@
gateway=@GATEWAY@
port=@PORT@
mtu=@MTU@
kind=@KIND@
allow_forward=@FORWARD@
folder=/etc/zelyonka-vpr/$unit
route() {
    ip -4 route show default | awk '$1=="default"{for (i=1;i<NF;i++) if($i=="dev"){print $(i+1);exit}}'
}
rule() {
    table=$1
    chain=$2
    shift 2
    if [ "$op" = up ]; then
        iptables -w 5 -t "$table" -C "$chain" "$@" 2>/dev/null ||
            iptables -w 5 -t "$table" -A "$chain" "$@"
    else
        if iptables -w 5 -t "$table" -C "$chain" "$@" 2>/dev/null; then
            iptables -w 5 -t "$table" -D "$chain" "$@" || true
        fi
    fi
}
op=$1
if [ "$op" = check ]; then
    [ ! -e "/sys/class/net/$unit" ] && [ ! -e "/run/$unit.wan" ] || exit 14
    used=$(ss -H -uan "sport = :$port") || exit 17
    [ -z "$used" ] || exit 18
    test -n "$(route)" || exit 19
    routes=$(ip -o -4 route show table all) || exit 17
    addresses=$(ip -o -4 addr show) || exit 17
    printf '%s\n%s\n' "$routes" "$addresses" | awk -v net="$net" '@NETCHECK@' || exit 28
    if [ "$(cat /proc/sys/net/ipv4/ip_forward)" != 1 ] && [ "$allow_forward" != 1 ]; then exit 29; fi
    exit 0
fi
if [ "$op" = up ]; then
    test -n "$(route)"
    if [ "$kind" = wg ]; then
        ip link add dev "$unit" type wireguard
        ip link set dev "$unit" alias "zelyonka-$unit"
        wg setconf "$unit" "$folder/config"
    else
        python3 -I "$folder/apply.py" "$unit"
    fi
    ip address add "$gateway/24" dev "$unit"
    ip link set dev "$unit" mtu "$mtu" up
    if [ "$(cat /proc/sys/net/ipv4/ip_forward)" != 1 ]; then
        [ "$allow_forward" = 1 ] || exit 1
        sysctl -q -w net.ipv4.ip_forward=1
        if [ -f "$folder/installing" ]; then touch "/run/$unit.forward"; fi
    fi
    wan=$(route)
    printf '%s\n' "$wan" > "/run/$unit.wan"
else
    [ "$op" = down ] || exit 1
    if [ "$kind" = wg ] && [ "$(cat "/sys/class/net/$unit/ifalias" 2>/dev/null || true)" = "zelyonka-$unit" ]; then
        ip link delete dev "$unit"
    fi
    [ -s "/run/$unit.wan" ] || exit 0
    wan=$(cat "/run/$unit.wan")
fi
rule filter INPUT -i "$wan" -p udp --dport "$port" -m comment --comment "$unit" -j ACCEPT
rule filter FORWARD -i "$unit" -s "$net" -o "$wan" -m comment --comment "$unit" -j ACCEPT
rule filter FORWARD -i "$wan" -d "$net" -o "$unit" -m conntrack --ctstate ESTABLISHED,RELATED -m comment --comment "$unit" -j ACCEPT
rule nat POSTROUTING -s "$net" -o "$wan" -m comment --comment "$unit" -j MASQUERADE
@INGRESS@if [ "$op" = down ]; then unlink "/run/$unit.wan"; fi
