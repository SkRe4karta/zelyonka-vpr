#!/bin/sh
set -eu
umask 077
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
unit=$1
kind=$2
digest=$3
allow_forward=$4
port=$5
shift 5
dest=/etc/zelyonka-vpr/$unit
service=/etc/systemd/system/$unit.service
exec 8>/run/zelyonka-vpr-install.lock
flock -n 8 || exit 21
tmp=$(mktemp -d /run/zelyonka-vpr.XXXXXXXX)
created=0
linked=0
done=0
before=$(cat /proc/sys/net/ipv4/ip_forward)
cleanup() {
    rc=$?
    trap - EXIT INT TERM HUP
    set +e
    if [ "$done" = 0 ]; then
        if [ "$linked" = 1 ]; then
            systemctl disable --now "$unit.service" >/dev/null 2>&1
            if cmp -s "$service" "$dest/unit"; then unlink "$service"; fi
            systemctl daemon-reload
        fi
        if [ "$created" = 1 ]; then
            if [ "$linked" = 1 ] && [ -f "$dest/network" ]; then /bin/sh "$dest/network" down; fi
            for name in unit unit.sha256 owner engine network config apply.py ingress.py installing; do
                if [ -f "$dest/$name" ]; then unlink "$dest/$name"; fi
            done
            rmdir "$dest"
            if [ "$kind" != rtc ] && [ "$before" = 0 ] && [ "$allow_forward" = 1 ] && [ -f "/run/$unit.forward" ]; then
                sysctl -q -w net.ipv4.ip_forward=0
                unlink "/run/$unit.forward"
            fi
        fi
    fi
    for name in unit owner engine network config apply.py ingress.py package.tar; do
        if [ -f "$tmp/$name" ]; then unlink "$tmp/$name"; fi
    done
    rmdir "$tmp"
    exit "$rc"
}
trap cleanup EXIT
trap 'exit 1' INT TERM HUP
cat > "$tmp/package.tar"
printf '%s  %s\n' "$digest" "$tmp/package.tar" | sha256sum -c - >/dev/null || exit 22
tar -xf "$tmp/package.tar" --no-same-owner --no-same-permissions -C "$tmp"
test ! -L /etc/zelyonka-vpr && test ! -e "$dest" && test ! -L "$dest" || exit 14
test ! -e "$service" && test ! -L "$service" && test ! -e "/sys/class/net/$unit" || exit 14
[ "$(systemctl show -p LoadState --value "$unit.service" 2>/dev/null || true)" = not-found ] || exit 14
if [ "$#" -gt 0 ]; then
    for pkg do case "$pkg" in iptables|wireguard-tools|python3-minimal|python3) ;; *) exit 16 ;; esac; done
    export DEBIAN_FRONTEND=noninteractive
    apt-get -q update >/dev/null 2>&1 || exit 23
    apt-get -q -y --no-install-recommends --no-remove --no-upgrade install "$@" >/dev/null 2>&1 || exit 23
fi
if [ ! -d /etc/zelyonka-vpr ]; then mkdir -m 700 /etc/zelyonka-vpr; fi
[ "$(stat -c '%u:%a' /etc/zelyonka-vpr)" = "0:700" ] || exit 14
mkdir -m 700 "$dest" || exit 14
created=1
for name in unit owner config engine network apply.py ingress.py; do
    if [ -f "$tmp/$name" ]; then install -m 600 "$tmp/$name" "$dest/$name"; fi
done
if [ -f "$dest/engine" ]; then chmod 755 "$dest/engine"; fi
# The package operation can take minutes. Repeat the checks under the lock
# before linking the service in case something else has taken these resources.
if [ "$kind" = rtc ]; then
    if [ "$port" -ne 0 ]; then
        used=$(ss -H -ltn "sport = :$port") || exit 17
        [ -z "$used" ] || exit 18
    fi
else
    [ ! -e "/run/$unit.forward" ] || exit 14
    /bin/sh "$dest/network" check
    # Repeat detection after apt under the install lock. Do not silently
    # retarget an exception if the firewall changed since the approved plan.
    actual=$(
@NFT_PROBE@
    ) || exit 36
    [ "$actual" = "@APPROVED_INGRESS@" ] || exit 36
    touch "$dest/installing"
fi
test ! -e "$service" && test ! -L "$service" && test ! -d "$service.d" || exit 14
sha256sum "$dest/unit" > "$dest/unit.sha256"
# A hard link fails closed if a file already occupies this service name.
ln "$dest/unit" "$service" || exit 14
linked=1
chmod 644 "$service"
systemctl daemon-reload
fragment=$(systemctl show -p FragmentPath --value "$unit.service") || exit 14
overrides=$(systemctl show -p DropInPaths --value "$unit.service") || exit 14
test "$fragment" = "$service" && test -z "$overrides" || exit 14
systemctl enable --now "$unit.service" >/dev/null 2>&1 || exit 24
sleep 2
systemctl is-active --quiet "$unit.service" || exit 24
if [ "$kind" != rtc ]; then
    test -d "/sys/class/net/$unit" && test -s "/run/$unit.wan" || exit 24
    wan=$(cat "/run/$unit.wan")
    [ "$(cat /proc/sys/net/ipv4/ip_forward)" = 1 ] || exit 29
    bound=$(ss -H -4 -uan "sport = :$port") || exit 17
    [ -n "$bound" ] || exit 44
    iptables -w 5 -C INPUT -i "$wan" -p udp --dport "$port" -m comment --comment "$unit" -j ACCEPT || exit 44
    if [ -f "$dest/ingress.py" ]; then
        python3 -I "$dest/ingress.py" check "$unit" "$wan" "$port" || exit 36
    fi
fi
done=1
if [ "$kind" != rtc ]; then unlink "$dest/installing"; fi
if [ "$kind" != rtc ] && [ -f "/run/$unit.forward" ]; then unlink "/run/$unit.forward"; fi
echo 'zv=installed'
