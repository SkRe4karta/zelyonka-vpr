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
