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
# Serialize operator changes with meter-driven restarts. A stop must not race
# the last per-key accounting tick and bring the meeting back online.
case "$action" in
    start|restart|stop|meeting)
        if grep -Fqx "LoadCredential=config:$folder/config" "$folder/unit"; then
            test ! -L "$folder/access.lock" || exit 25
            exec 9>"$folder/access.lock"
            flock -w 15 9 || exit 21
        fi
        ;;
esac
fragment=$(systemctl show -p FragmentPath --value "$unit.service") || exit 25
overrides=$(systemctl show -p DropInPaths --value "$unit.service") || exit 25
test "$fragment" = "/etc/systemd/system/$unit.service" || exit 25
dropin="/run/systemd/system/$unit.service.d/55-zv-members.conf"
if [ -n "$overrides" ]; then
    test "$overrides" = "$dropin" && test ! -L "$dropin" && test -f "$dropin" || exit 25
    test ! -L "/run/systemd/system/$unit.service.d" && test "$(stat -c '%u:%a' "$dropin")" = "0:600" || exit 25
    grep -Fqx "LoadCredential=config:$folder/config" "$folder/unit" || exit 25
    base_override() {
        printf '[Service]\nLoadCredential=\nLoadCredential=config:%s/room.json\n' "$folder"
    }
    if ! base_override | cmp -s - "$dropin"; then
        test ! -L "$folder/room-keys" && test -d "$folder/room-keys" || exit 25
        test ! -L "$folder/room-keys/active" && test -f "$folder/room-keys/active" || exit 25
        { base_override; printf 'BindReadOnlyPaths=%s/room-keys:/run/%s/room-keys\n' "$folder" "$unit"; } |
            cmp -s - "$dropin" || exit 25
    fi
fi
digest() {
    sha256sum "$folder/config" | awk '{print $1}'
}
current=$(digest)
[ -n "$current" ] && { [ "$current" = "$5" ] || [ "$current" = "$4" ]; } || exit 30
if [ -f "$folder/transition" ] && [ "$action" != restart ]; then exit 31; fi
# The unit checksum does not cover its bind-mounted executable. Validate
# against the client's pins before touching a meeting, including rollback.
verify_image() {
    if [ "$1" = wire ]; then
        test -f "$folder/network" && test ! -L "$folder/network" || exit 25
        if grep -Fqx "LoadCredential=config:$folder/config" "$folder/unit"; then exit 25; fi
        return
    fi
    grep -Fqx "BindReadOnlyPaths=$folder/engine:/run/$unit/engine" "$folder/unit" || exit 25
    test ! -L "$folder/engine" && test -f "$folder/engine" || exit 25
    installed=$(sha256sum "$folder/engine" | cut -d' ' -f1)
    test -n "$installed" || exit 22
    case "$1" in
        rtc) test "$installed" = "$2" || test "$installed" = "@RTC018@" || test "$installed" = "@RTC019@" || test "$installed" = "@RTCRC5@" || test "$installed" = "@RTC100@" || exit 22 ;;
        guest)
            if [ "$installed" != "$2" ] && [ "$installed" != "@GUESTRC1@" ]; then
                test "$action" = status && { test "$installed" = "$3" || test "$installed" = "$4"; } || exit 22
            fi
            ;;
        *) exit 25 ;;
    esac
}
case "$action" in
    status|start|restart|meeting) verify_image "${6}" "${7-}" "${8-}" "${9-}" ;;
esac
case "$action" in
    status) ;;
    members)
        /usr/bin/python3 -I -c 'import fcntl, http.client, ipaddress, json, tempfile' >/dev/null 2>&1 || exit 38
        tmp=$(mktemp "$folder/helper.XXXXXXXX")
        trap 'if [ -f "$tmp" ]; then unlink "$tmp"; fi' EXIT
        cat > "$tmp" <<'ZV_MEMBERS'
@MEMBERS@
ZV_MEMBERS
        printf '%s  %s\n' "$7" "$tmp" | sha256sum -c - >/dev/null || exit 22
        # A watch unit includes the engine pin in its command, even for
        # WireGuard. Preserve it across the 0.18 -> 0.19 client update.
        if [ "$6" = rtc ]; then
            verify_image rtc "$8"
            engine=$installed
        else
            engine='@RTC018@'
        fi
        /usr/bin/python3 -I "$tmp" "$unit" "$owner" "$6" "$engine"
        exit 0
        ;;
    guest-path)
        # A public exit IP alone cannot distinguish a desktop relay. Compare
        # the managed peer's endpoint with the live Linux process's UDP socket.
        # Endpoints, PIDs, meeting data and public keys never leave this host.
        wire=$6
        port=$7
        case "$wire" in zv?????????????) ;; *) exit 25 ;; esac
        case "$port" in ''|*[!0-9]*) exit 25 ;; esac
        test "$port" -ge 1024 && test "$port" -le 65535 || exit 25
        systemctl is-active --quiet "$unit.service" || exit 24
        systemctl is-active --quiet "$wire.service" || exit 37
        test "$(cat "/sys/class/net/$wire/ifalias")" = "zelyonka-$wire" || exit 37
        test "$(wg show "$wire" listen-port)" = "$port" || exit 37
        pid=$(systemctl show -p MainPID --value "$unit.service")
        # Read-only evidence from pinned server releases. An upgrade
        # of the Windows guest does not require replacing the Linux service.
        test "$pid" -gt 1 || exit 22
        live=$(sha256sum "/proc/$pid/exe" | cut -d' ' -f1)
        test -n "$live" && { test "$live" = "$8" || test "$live" = "$9" || test "$live" = "${10}" || test "$live" = "@GUESTRC1@"; } || exit 22
        if systemctl is-enabled --quiet "$unit.service"; then echo enabled=1; else echo enabled=0; fi
        if systemctl is-enabled --quiet "$wire.service"; then echo wire_enabled=1; else echo wire_enabled=0; fi
        endpoint=$(wg show "$wire" endpoints | awk '
            NR==1 && $2 ~ /^127[.]0[.]0[.]1:[0-9]+$/ {ep=$2}
            END {if(NR==1) print ep}')
        ss -Huanp | awk -v pid="$pid" -v src="$endpoint" -v dst="127.0.0.1:$port" '@GUESTCHECK@'
        test "$(systemctl show -p MainPID --value "$unit.service")" = "$pid" || exit 24
        exit 0
        ;;
    ingress)
        # Only the exact installer-generated network hook may be extended.
        port=$6
        case "$port" in ''|*[!0-9]*) exit 25 ;; esac
        systemctl is-active --quiet "$unit.service" || exit 24
        test -f "$folder/network" && test ! -L "$folder/network" || exit 25
        test -d "/sys/class/net/$unit" && test -s "/run/$unit.wan" || exit 25
        wan=$(cat "/run/$unit.wan")
        command -v python3 >/dev/null && command -v nft >/dev/null || exit 36
        file="$folder/ingress.py"
        test ! -L "$file" || exit 25
        tmp=$(mktemp "$folder/helper.XXXXXXXX")
        next=$(mktemp "$folder/hook.XXXXXXXX")
        trap 'if [ -f "$tmp" ]; then unlink "$tmp"; fi; if [ -f "$next" ]; then unlink "$next"; fi' EXIT
        cat > "$tmp"
        printf '%s  %s\n' "$7" "$tmp" | sha256sum -c - >/dev/null || exit 22
        if [ -e "$file" ]; then cmp -s "$file" "$tmp" || exit 25; fi
        checksum=$(sha256sum "$folder/network" | awk '{print $1}')
        if [ "$checksum" = "$8" ] || [ "$checksum" = "$9" ]; then
            sed '/^if .*then unlink .*wan/i\python3 -I "$folder/ingress.py" "$op" "$unit" "$wan" "$port"' "$folder/network" > "$next"
            /bin/sh -n "$next" || exit 25
            test "$(grep -c 'ingress.py' "$next")" = 1 || exit 25
        else
            sed '/^python3 -I .*ingress.py/d' "$folder/network" > "$next"
            sum=$(sha256sum "$next" | awk '{print $1}')
            { [ "$sum" = "$8" ] || [ "$sum" = "$9" ]; } && test -f "$file" || exit 25
            : > "$next"
        fi
        python3 -I "$tmp" up "$unit" "$wan" "$port" || exit 36
        python3 -I "$tmp" check "$unit" "$wan" "$port" || exit 36
        if [ ! -e "$file" ]; then mv "$tmp" "$file"; fi
        if [ -s "$next" ]; then mv -f "$next" "$folder/network"; fi
        echo 'zv=ingress'
        exit 0
        ;;
    filtermap)
        # Report base-chain policy and placement, without dumping user rules.
        if ! command -v nft >/dev/null; then echo unavailable; exit 0; fi
        nft -j list ruleset | python3 -I -c '
import json, sys, re
objects = json.load(sys.stdin)["nftables"]
for o in objects:
    c = o.get("chain", {})
    if c.get("family") not in ("inet","ip") or c.get("hook") not in ("input","forward","output"):
        continue
    names = [c[k] for k in ("family","table","name","hook","policy")]
    if not all(re.fullmatch(r"[a-zA-Z0-9_-]{1,48}", x) for x in names):
        continue
    rules = [r["rule"] for r in objects if "rule" in r and all(r["rule"].get(k) == c[k] for k in ("family","table")) and r["rule"]["chain"] == c["name"]]
    closes = sum(any("drop" in e or "reject" in e for e in r.get("expr",[])) for r in rules)
    print(*names, int(c["prio"]), len(rules), closes)
'
        exit 0
        ;;
    checklocal)
        # A single diagnostic batch of encrypted client datagrams. Only the
        # managed local UDP listener is eligible. No forwarding or payload logs.
        port=$6
        case "$port" in ''|*[!0-9]*) exit 25 ;; esac
        test "$port" -ge 1024 && test "$port" -le 65535 || exit 25
        grep -q "^port=$port$" "$folder/network" || exit 25
        test -d "/sys/class/net/$unit" || exit 25
        python3 -I -c '
import socket, sys
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
    s.connect(("127.0.0.1", int(sys.argv[1])))
    s.settimeout(3)
    for packet in range(9):
        prefix = sys.stdin.buffer.read(2)
        if not prefix:
            break
        n = int.from_bytes(prefix, "big")
        if not 0 < n <= 2048:
            sys.exit(25)
        data = sys.stdin.buffer.read(n)
        if len(data) != n:
            sys.exit(25)
        s.send(data)
    try:
        print(len(s.recv(4096)))
    except socket.timeout:
        print(0)
' "$port"
        exit 0
        ;;
    counters|observe)
        # The ownership, unit, and digest checks above apply here as well.
        # Return only numbers. Never expose peer keys, logs or endpoint addresses.
        restarts=$(systemctl show -p NRestarts --value "$unit.service")
        printf 'restarts=%s\n' "$restarts"
        stats="/sys/class/net/$unit/statistics"
        if [ -d "$stats" ]; then
            if [ "$action" = observe ]; then
                port=$8
                case "$port" in ''|*[!0-9]*) exit 25 ;; esac
                test "$port" -ge 1024 && test "$port" -le 65535 || exit 25
                grep -q "^port=$port$" "$folder/network" || exit 25
                if command -v tcpdump >/dev/null && command -v timeout >/dev/null; then
                    # Restrict to this service on its uplink. Only emit packet
                    # counts per direction, never endpoints or payloads.
                    wan=$(cat "/run/$unit.wan")
                    timeout 14 tcpdump -p -nn -t -q -s 48 -i "$wan" -c 1000 "ip and udp port $port" 2>/dev/null |
                      awk -v end="[.]"$port"$" '
                        $1=="IP" && $2 ~ end {outgoing++}
                        $1=="IP" && substr($4,1,length($4)-1) ~ end {incoming++}
                        END {print "udp_in=" (incoming+0); print "udp_out=" (outgoing+0)}'
                fi
            fi
            printf 'rx=%s\ntx=%s\n' "$(cat "$stats/rx_packets")" "$(cat "$stats/tx_packets")"
            printf 'rx_errors=%s\n' "$(cat "$stats/rx_errors")"
            if command -v nft >/dev/null; then
                nft list ruleset 2>/dev/null | awk '
                  /hook input / {inc++; if ($0 ~ /policy drop/) drop++}
                  /hook output / {out++; if ($0 ~ /policy drop/) dropout++}
                  /hook forward / {fwd++}
                  END {print "nft_in=" (inc+0);print "nft_drop=" (drop+0);print "nft_out=" (out+0);print "nft_dropout=" (dropout+0);print "nft_forward=" (fwd+0)}'
            fi
            if command -v iptables-legacy-save >/dev/null; then
                iptables-legacy-save -c 2>/dev/null | awk '
                  /^:INPUT DROP/ {policy=1}
                  /-A INPUT / && /-j (REJECT|DROP)/ {n++}
                  END {print "legacy_drop=" (policy+0);print "legacy_deny=" (n+0)}'
            fi
            if command -v iptables-nft-save >/dev/null; then
                iptables-nft-save -c 2>/dev/null | awk '
                  /-A INPUT / && /-j (REJECT|DROP)/ {n++}
                  END {print "nft_deny=" (n+0)}'
            fi
            ip -4 rule show | awk 'END {print "policy_rules=" NR}'
            awk '$1=="Udp:" && $2=="InDatagrams" { for(i=2;i<=NF;i++) if($i=="InErrors") c=i; next }
                 $1=="Udp:" && c && $c ~ /^[0-9]+$/ {printf "udp_errors=%.0f\n", $c}' /proc/net/snmp
            ss -H -uan "sport = :$8" | awk 'END {print "bound=" NR}'
            for chain in INPUT FORWARD; do
                iptables -w 4 -t filter -nvxL "$chain" | awk -v unit="$unit" -v key="$chain" '
                    index($0, "/* " unit " */") {sum+=$1; bytes+=$2; n++}
                    END {printf "%s=%.0f\n%s_rules=%d\n", key, sum, key, n; if(key=="INPUT") printf "input_bytes=%.0f\n", bytes}'
            done
            awk '$1=="Udp:" && $2=="InDatagrams" { for(i=2;i<=NF;i++) if($i=="InCsumErrors") c=i; next }
                 $1=="Udp:" && c && $c ~ /^[0-9]+$/ {printf "checksum_errors=%.0f\n", $c}' /proc/net/snmp
            iptables -w 4 -t nat -nvxL POSTROUTING | awk -v unit="$unit" '
                index($0, "/* " unit " */") {sum+=$1; n++}
                END {printf "nat=%.0f\nnat_rules=%d\n", sum, n}'
            if [ ! -f "$folder/engine" ] && command -v wg >/dev/null; then
                key_hash() { printf '%s' "$1" | sha256sum | awk '{print $1}'; }
                if [ "$(key_hash "$(wg show "$unit" public-key)")" = "$6" ]; then echo server_ok=1; else echo server_ok=0; fi
                if [ "$(key_hash "$(wg show "$unit" peers)")" = "$7" ]; then echo peer_ok=1; else echo peer_ok=0; fi
                wg show "$unit" latest-handshakes | awk '$2 > 0 {ok=1} END {print "handshake=" (ok+0)}'
                wg show "$unit" transfer | awk '{rx+=$2; tx+=$3} END {printf "in_bytes=%.0f\nout_bytes=%.0f\n", rx, tx}'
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
            if k == b"endpoint":
                print("endpoint=" + str(int(bool(v))))
            if k == b"public_key":
                print("peer_ok=" + str(int(hashlib.sha256(base64.b64encode(bytes.fromhex(v.decode("ascii")))).hexdigest() == sys.argv[2])))
PY
            fi
        else
            pid=$(systemctl show -p MainPID --value "$unit.service")
            if [ "$pid" -gt 0 ] && command -v ss >/dev/null; then
                if [ "$action" = observe ]; then
                    # Restrict the measurement to this unit's HTTPS lab probe.
                    # Only TCP byte totals are reported. Do not collect payloads.
                    i=0
                    while [ "$i" -lt 55 ]; do
                        ss -HtnipO 'dst 1.1.1.1 and dport = :443' 2>/dev/null || :
                        i=$((i + 1))
                        sleep 0.6
                    done | awk -v pid="$pid" '
                        index($0, "pid=" pid ",") {
                            seen++
                            for(i=1;i<=NF;i++) {
                                split($i,val,":")
                                if(val[1]=="bytes_sent" && val[2]+0>sent) sent=val[2]+0
                                if(val[1]=="bytes_received" && val[2]+0>recv) recv=val[2]+0
                            }
                        }
                        END {print "trace_samples=" (seen+0); print "trace_tx=" (sent+0); print "trace_rx=" (recv+0)}'
                fi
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
        # A second admin PC may not yet have refreshed its local member list.
        # A room change must never strand issued users or reuse a member key.
        if [ -f "$folder/members.json" ]; then
            /usr/bin/python3 -I - "$folder" "$tmp" <<'PY' || exit 42
import json, sys
from pathlib import Path
root = Path(sys.argv[1])
before = json.loads((root / "config").read_bytes())
after = json.loads(Path(sys.argv[2]).read_bytes())
users = json.loads((root / "members.json").read_bytes())
for u in users:
    if (after["auth"]["provider"] != "telemost" or "protocol" in after or
            (u["room"] == before["room"]["id"]) != (u["room"] == after["room"]["id"]) or
            u["key"] == after["crypto"]["key"].lower()):
        raise SystemExit(42)
PY
        fi
        # Let the watcher rebuild the overlay from the newly verified config.
        # The owner-only base file remains the rollback point for both modes.
        if [ -n "$overrides" ]; then
            unlink "$dropin"
            systemctl daemon-reload || exit 25
        fi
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
            verify_image "$6" "$7"
            systemctl restart "$unit.service" >/dev/null 2>&1 || exit 26
            sleep 2
            systemctl is-active --quiet "$unit.service" || exit 26
            unlink "$folder/transition"
            exit 27
        fi
        ;;
    *) exit 25 ;;
esac
link=
if systemctl is-active --quiet "$unit.service"; then
    echo 'zv=running'
    if [ "$action" = status ] && [ "${6-}" = rtc ]; then
        link=unknown
        pid=$(systemctl show -p MainPID --value "$unit.service") || pid=0
        if test "$pid" -gt 1 && [ "$(sha256sum "/proc/$pid/exe" | cut -d' ' -f1)" = "$installed" ]; then
            link=$(/usr/bin/python3 -I - "$unit" "$owner" rtc "$installed" link 2>/dev/null <<'ZV_LINK'
@MEETINGSTATE@
ZV_LINK
            ) || link=unknown
        fi
    fi
else
    echo 'zv=stopped'
fi
printf 'digest=%s\n' "$(digest)"
case "$link" in up|down|connecting|unknown) printf 'link=%s\n' "$link" ;; esac
