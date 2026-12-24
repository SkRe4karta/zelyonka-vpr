#!/bin/sh
set -eu
export LC_ALL=C PATH=/usr/sbin:/usr/bin:/sbin:/bin
unit=$1
owner=$2
action=$3
main=$4
trial=$5
want=$6
rollback=$7
config_digest=$8
config_len=$9
wire=${10}
port=${11}
umask 077
case "$unit" in zv?????????????) ;; *) exit 25 ;; esac
folder=/etc/zelyonka-vpr/$unit
dir=/run/$unit-guest
timer=$unit-restore-guest
override=/run/systemd/system/$unit.service.d
file=$override/70-zv-guest.conf
digest() { sha256sum "$1" | cut -d' ' -f1; }
alive() {
    systemctl is-active --quiet "$unit.service" || exit 24
    pid=$(systemctl show -p MainPID --value "$unit.service")
    test "$pid" -gt 1 && test "$(digest "/proc/$pid/exe")" = "$1" || exit 22
}
exec 8>/run/zelyonka-vpr-install.lock
flock -w 10 8 || exit 21
for path in /etc/zelyonka-vpr "$folder"; do
    test ! -L "$path" && test "$(stat -c '%u:%a' "$path")" = 0:700 || exit 25
done
for name in unit owner engine config unit.sha256; do
    test -f "$folder/$name" && test ! -L "$folder/$name" || exit 25
done
test "$(cat "$folder/owner")" = "$owner" && test ! -e "$folder/transition" || exit 25
installed=$(digest "$folder/engine")
if [ "$installed" = "@RTC018@" ] || [ "$installed" = "@RTC019@" ] || [ "$installed" = "@RTCRC5@" ] || [ "$installed" = "@RTC100@" ]; then main=$installed; fi
test "$installed" = "$main" && test "$(digest "$folder/config")" = "$want" || exit 30
sha256sum -c "$folder/unit.sha256" >/dev/null || exit 25
test "$(systemctl show -p FragmentPath --value "$unit.service")" = "/etc/systemd/system/$unit.service" || exit 25
cmp -s "$folder/unit" "/etc/systemd/system/$unit.service" || exit 25
grep -qxF "BindReadOnlyPaths=$folder/engine:/run/$unit/engine" "$folder/unit" || exit 25
if [ "$action" = trial ]; then
    case "$wire" in zv?????????????) ;; *) exit 25 ;; esac
    systemctl is-active --quiet "$wire.service" || exit 25
    test "$(cat "/sys/class/net/$wire/ifalias")" = "zelyonka-$wire" || exit 25
    test "$(wg show "$wire" listen-port)" = "$port" || exit 25
    test "$config_len" -gt 0 && test "$config_len" -le 4096 || exit 25
    grep -qxF "LoadCredential=config:$folder/config" "$folder/unit" || exit 25
    test -z "$(systemctl show -p DropInPaths --value "$unit.service")" || exit 25
    test ! -e "$folder/engine-guest" && test ! -L "$folder/engine-guest" || exit 14
    test ! -e "$override" && test ! -L "$override" && test ! -e "$dir" && test ! -L "$dir" || exit 14
    command -v systemd-run >/dev/null || exit 16
    alive "$main"
    mkdir -m 700 "$dir" || exit 14
    trap 'for f in engine restore dropin config; do if [ -f "$dir/$f" ]; then unlink "$dir/$f"; fi; done; rmdir "$dir" 2>/dev/null || :' EXIT
    dd bs=1 count="$config_len" of="$dir/config" 2>/dev/null
    test "$(digest "$dir/config")" = "$config_digest" || exit 22
    cat > "$dir/engine"
    test "$(digest "$dir/engine")" = "$trial" || exit 22
    chmod 700 "$dir/engine"
    printf '[Service]\nLoadCredential=\nLoadCredential=config:%s/config\nBindReadOnlyPaths=\nBindReadOnlyPaths=%s/engine-guest:/run/%s/engine\n' "$dir" "$folder" "$unit" > "$dir/dropin"
    cat > "$dir/restore" <<'ZV_REVERT'
#!/bin/sh
set -eu
export LC_ALL=C PATH=/usr/sbin:/usr/bin:/sbin:/bin
unit=$1
main=$2
trial=$3
case "$unit" in zv?????????????) ;; *) exit 25 ;; esac
dir=/run/$unit-guest
file=/run/systemd/system/$unit.service.d/70-zv-guest.conf
test ! -L "$dir" && test "$(stat -c '%u:%a' "$dir")" = 0:700 || exit 25
exec 8>/run/zelyonka-vpr-install.lock
flock -w 40 8 || exit 21
if [ -e "$file" ]; then
    test ! -L "$file" && cmp -s "$file" "$dir/dropin" || exit 25
    unlink "$file"
    rmdir "/run/systemd/system/$unit.service.d" 2>/dev/null || :
fi
systemctl daemon-reload
# Timer recovery runs independently, up to 12 minutes after the SSH check.
# Never start an image that changed in the meantime, even to restore service.
original=/etc/zelyonka-vpr/$unit/engine
if [ -L "$original" ] || [ ! -f "$original" ] || [ "$(sha256sum "$original" | cut -d' ' -f1)" != "$main" ]; then
    systemctl stop "$unit.service" || exit 26
    exit 22
fi
systemctl restart "$unit.service"
sleep 3
systemctl is-active --quiet "$unit.service" || exit 24
pid=$(systemctl show -p MainPID --value "$unit.service")
test "$pid" -gt 1 && test "$(sha256sum "/proc/$pid/exe" | cut -d' ' -f1)" = "$main" || exit 26
test -z "$(systemctl show -p DropInPaths --value "$unit.service")" || exit 25
temp=/etc/zelyonka-vpr/$unit/engine-guest
if [ -f "$temp" ] && [ ! -L "$temp" ] && [ "$(sha256sum "$temp" | cut -d' ' -f1)" = "$trial" ]; then unlink "$temp"; fi
test ! -e "$temp" || exit 25
for path in engine dropin config restore; do if [ -f "$dir/$path" ]; then unlink "$dir/$path"; fi; done
rmdir "$dir"
echo rtc=original
ZV_REVERT
    test "$(digest "$dir/restore")" = "$rollback" || exit 22
    chmod 700 "$dir/restore"
    /bin/sh -n "$dir/restore" || exit 25
    systemd-run --quiet --collect --unit="$timer" --on-active=12min --timer-property=AccuracySec=5s /bin/sh "$dir/restore" "$unit" "$main" "$trial" || exit 25
    trap - EXIT
    systemctl is-active --quiet "$timer.timer" || exit 25
    install -m 755 "$dir/engine" "$folder/engine-guest"
    test "$(digest "$folder/engine-guest")" = "$trial" || exit 22
    mkdir -m 755 "$override" || exit 14
    install -m 644 "$dir/dropin" "$file"
    systemctl daemon-reload
    test "$(systemctl show -p DropInPaths --value "$unit.service")" = "$file" || exit 25
    systemctl restart "$unit.service" || exit 24
    sleep 3
elif [ "$action" = restore ]; then
    if [ ! -e "$dir" ]; then
        test -z "$(systemctl show -p DropInPaths --value "$unit.service")" || exit 25
        alive "$main"
        echo rtc=original
        exit 0
    fi
    test ! -L "$dir" && test "$(stat -c '%u:%a' "$dir")" = 0:700 || exit 25
    test "$(digest "$dir/restore")" = "$rollback" || exit 22
    flock -u 8
    /bin/sh "$dir/restore" "$unit" "$main" "$trial"
    systemctl stop "$timer.timer" >/dev/null 2>&1 || :
    exit 0
elif [ "$action" != check ]; then exit 25; fi
if [ ! -e "$file" ]; then
    test -z "$(systemctl show -p DropInPaths --value "$unit.service")" || exit 25
    alive "$main"
    echo rtc=original
else
    systemctl is-active --quiet "$timer.timer" || exit 25
    alive "$trial"
    test "$(digest "$dir/config")" = "$config_digest" || exit 22
    echo rtc=temporary
fi
