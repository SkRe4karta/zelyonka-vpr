# ss -Huanp. Require the exact connected UDP socket of the systemd MainPID.
src ~ /^127[.]0[.]0[.]1:[0-9]+$/ && $1 == "ESTAB" && $4 == src && $5 == dst &&
    index($0, "pid=" pid ",") {ok=1}
END {print "guest_socket=" (ok+0)}
