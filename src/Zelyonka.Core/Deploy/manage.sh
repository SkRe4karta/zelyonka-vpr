#!/bin/sh
set -eu
export LC_ALL=C PATH=/usr/sbin:/usr/bin:/sbin:/bin
unit=$1
owner=$2
action=$3
folder=/etc/zelyonka-vpr/$unit
umask 077
exec 8>/run/zelyonka-vpr-install.lock
flock -n 8 || exit 21
test ! -L /etc/zelyonka-vpr && test "$(stat -c '%u:%a' /etc/zelyonka-vpr)" = "0:700" || exit 25
test ! -L "$folder" && test -d "$folder" && test "$(stat -c '%u:%a' "$folder")" = "0:700" || exit 25
for file in owner unit unit.sha256 config; do
    test ! -L "$folder/$file" && test -f "$folder/$file" || exit 25
done
[ "$(cat "$folder/owner")" = "$owner" ] || exit 25
sha256sum -c "$folder/unit.sha256" >/dev/null 2>&1 || exit 25
test ! -L "/etc/systemd/system/$unit.service" && test -f "/etc/systemd/system/$unit.service" || exit 25
cmp -s "$folder/unit" "/etc/systemd/system/$unit.service" || exit 25
fragment=$(systemctl show -p FragmentPath --value "$unit.service") || exit 25
overrides=$(systemctl show -p DropInPaths --value "$unit.service") || exit 25
test "$fragment" = "/etc/systemd/system/$unit.service" && test -z "$overrides" || exit 25
digest() {
    sha256sum "$folder/config" | awk '{print $1}'
}
current=$(digest)
[ -n "$current" ] && { [ "$current" = "$5" ] || [ "$current" = "$4" ]; } || exit 30
if [ -f "$folder/transition" ] && [ "$action" != restart ]; then exit 31; fi
case "$action" in
    status) ;;
    counters)
        # The ownership, unit, and digest checks above apply here as well.
        # Return only numbers. Never expose peer keys, logs or endpoint addresses.
        restarts=$(systemctl show -p NRestarts --value "$unit.service")
        printf 'restarts=%s\n' "$restarts"
        stats="/sys/class/net/$unit/statistics"
        if [ -d "$stats" ]; then
            printf 'rx=%s\ntx=%s\n' "$(cat "$stats/rx_packets")" "$(cat "$stats/tx_packets")"
            printf 'rx_errors=%s\n' "$(cat "$stats/rx_errors")"
            for chain in INPUT FORWARD; do
                iptables -w 4 -t filter -nvxL "$chain" | awk -v unit="$unit" -v key="$chain" '
                    index($0, "/* " unit " */") {sum+=$1; n++}
                    END {printf "%s=%.0f\n%s_rules=%d\n", key, sum, key, n}'
            done
            iptables -w 4 -t nat -nvxL POSTROUTING | awk -v unit="$unit" '
                index($0, "/* " unit " */") {sum+=$1; n++}
                END {printf "nat=%.0f\nnat_rules=%d\n", sum, n}'
            if [ ! -f "$folder/engine" ] && command -v wg >/dev/null; then
                key_hash() { printf '%s' "$1" | sha256sum | awk '{print $1}'; }
                if [ "$(key_hash "$(wg show "$unit" public-key)")" = "$6" ]; then echo server_ok=1; else echo server_ok=0; fi
                if [ "$(key_hash "$(wg show "$unit" peers)")" = "$7" ]; then echo peer_ok=1; else echo peer_ok=0; fi
                wg show "$unit" latest-handshakes | awk '$2 > 0 {ok=1} END {print "handshake=" (ok+0)}'
                wg show "$unit" transfer | awk '{rx+=$2; tx+=$3} END {print "in_bytes=" (rx+0); print "out_bytes=" (tx+0)}'
                wg show "$unit" endpoints | awk '$2!="(none)" {ok=1} END {print "endpoint=" (ok+0)}'
                wg show "$unit" listen-port | awk '{print "port=" $1}'
            elif [ -S "/var/run/amneziawg/$unit.sock" ]; then
                # The UAPI response contains secrets, filter on the host. Return
                # only integer counters and never write the response to disk.
                python3 -I - "$unit" "$7" <<'PY'
import base64
import hashlib
import socket
import sys
with socket.socket(socket.AF_UNIX) as s:
    s.settimeout(3)
    s.connect("/var/run/amneziawg/" + sys.argv[1] + ".sock")
    s.sendall(b"get=1\n\n")
    with s.makefile("rb") as stream:
        for line in stream:
            if not line.strip():
                break
            k, _, v = line.strip().partition(b"=")
            for key, name in [(b"rx_bytes","in_bytes"), (b"tx_bytes","out_bytes"), (b"listen_port","port")]:
                if key == k and v.isdigit():
                    print(name + "=" + str(int(v)))
            if k == b"last_handshake_time_sec" and v.isdigit():
                print("handshake=" + str(int(int(v) > 0)))
            if k == b"public_key":
                print("peer_ok=" + str(int(hashlib.sha256(base64.b64encode(bytes.fromhex(v.decode("ascii")))).hexdigest() == sys.argv[2])))
PY
            fi
        else
            pid=$(systemctl show -p MainPID --value "$unit.service")
            if [ "$pid" -gt 0 ] && command -v ss >/dev/null; then
                ss -Htanp | awk -v pid="$pid" 'index($0, "pid=" pid ",") && $1=="ESTAB" {n++} END {print "tcp=" (n+0)}'
                ss -Huanp | awk -v pid="$pid" 'index($0, "pid=" pid ",") {n++} END {print "udp=" (n+0)}'
            fi
        fi
        exit 0
        ;;
    start|restart)
        systemctl "$action" "$unit.service" >/dev/null 2>&1 || exit 24
        sleep 2
        systemctl is-active --quiet "$unit.service" || exit 24
        if [ -f "$folder/transition" ]; then unlink "$folder/transition"; fi
        ;;
    stop)
        systemctl stop "$unit.service" >/dev/null 2>&1 || exit 32
        if systemctl is-active --quiet "$unit.service"; then exit 32; fi
        ;;
    meeting)
        grep -q '^DynamicUser=yes$' "$folder/unit" || exit 25
        [ "$current" = "$5" ] || exit 30
        tmp=$(mktemp "$folder/new.XXXXXXXX")
        trap 'if [ -f "$tmp" ]; then unlink "$tmp"; fi' EXIT
        cat > "$tmp"
        printf '%s  %s\n' "$4" "$tmp" | sha256sum -c - >/dev/null || exit 22
        [ ! -L "$folder/config.previous" ] || exit 25
        install -m 600 "$folder/config" "$folder/config.previous"
        # A dropped SSH session between rename and restart is recoverable.
        # Status alone cannot tell which file the daemon actually loaded.
        touch "$folder/transition"
        mv -f "$tmp" "$folder/config"
        if systemctl restart "$unit.service" >/dev/null 2>&1 && sleep 2 && systemctl is-active --quiet "$unit.service"; then
            unlink "$folder/transition"
        else
            install -m 600 "$folder/config.previous" "$folder/config"
            systemctl restart "$unit.service" >/dev/null 2>&1 || exit 26
            sleep 2
            systemctl is-active --quiet "$unit.service" || exit 26
            unlink "$folder/transition"
            exit 27
        fi
        ;;
    *) exit 25 ;;
esac
if systemctl is-active --quiet "$unit.service"; then echo 'zv=running'; else echo 'zv=stopped'; fi
printf 'digest=%s\n' "$(digest)"
