"""Per-profile access management. Only the original installer owns the base unit.
The SSH request is JSON on stdin. The watcher only handles entries in its own registry.
"""
import base64
import fcntl
import hashlib
import http.client
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import tempfile
import time

# Preserve verified installations using a second room or inline key list.
LEGACY = {
    "7f15dcb9587db7fb33cf55c07a1ec15b3833701deac8d9c13404d68ab658d888",
    "da3a3c5cd1d440c5bbbe2180c79a539a88f5c3a636ecb6ccc1d7469cc9872736",
}
# Single-room helpers sharing the current unit and registry. The first
# mishandled /stats, the second lacked the reset safety check. Upgrade only
# these exact builds, only on an RTC write. Wire services keep their code.
BROKEN_RTC_METER = "0af9586305a9cf17879d467818570bae23dbaa34817e633c41b1170c75e089d1"
PRE_PIN_RTC_METER = "f3aa224a472d4aa10955b86c046d2964860de8e93e48490828562584eb8f9f34"
RC1_RTC_METER = "598217bc35b441da6a4f397bbfa58c5bd64a698af805151a9eaabac94109e9d5"


def require(condition, code=40):
    if not condition:
        raise SystemExit(code)


def digest(value):
    return hashlib.sha256(value).hexdigest()


def verify_engine():
    path = root / "engine"
    try:
        require(not path.is_symlink() and path.is_file(), 22)
        checksum = hashlib.sha256()
        with path.open("rb") as stream:
            for block in iter(lambda: stream.read(1024 * 1024), b""):
                checksum.update(block)
        require(checksum.hexdigest() == engine, 22)
    except OSError:
        raise SystemExit(22) from None


def previous_meter(value):
    return value in (BROKEN_RTC_METER, PRE_PIN_RTC_METER, RC1_RTC_METER)


def write(path, data, mode=None):
    if isinstance(data, str):
        data = data.encode()
    if path.exists() and path.read_bytes() == data:
        return
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
        f.write(data)
        f.flush()
        if mode is not None:
            os.chmod(f.name, mode)
        os.fsync(f.fileno())
    os.replace(f.name, path)


def run(*args, data=b"", check=True):
    return subprocess.run(args, input=data, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                          check=check, timeout=30)


def active(service):
    return run("systemctl", "is-active", "--quiet", service, check=False).returncode == 0


def install():
    # Keep every file private. Refuse existing units, symlinks, drop-ins and code drift.
    cleanup = (f"ExecStopPost=/usr/bin/python3 -I {root}/access.py {unit} {owner} {kind} {engine} reset\n"
               if kind == "rtc" else "")
    files = {watch_name: f"""[Unit]
Description=zelyonka vpr access {unit}
After={unit + '.service' if kind != 'rtc' else 'network-online.target'}

[Service]
Type=simple
UMask=0077
NoNewPrivileges=yes
PrivateTmp=yes
ProtectHome=yes
ExecStart=/usr/bin/python3 -I {root}/access.py {unit} {owner} {kind} {engine} watch
{cleanup}Restart=always
RestartSec=5
StandardOutput=null
StandardError=null

[Install]
WantedBy=multi-user.target
"""}
    script = Path(__file__).read_bytes()
    target = root / "access.py"
    require(not target.is_symlink(), 41)
    installed = target.read_bytes() if target.exists() else None
    upgrade = kind == "rtc" and installed is not None and previous_meter(digest(installed))
    require(installed is None or installed == script or upgrade, 41)
    system = Path("/etc/systemd/system")
    for name, body in files.items():
        path = system / name
        require(not path.is_symlink() and (not path.exists() or
                target.exists() and path.read_bytes() == body.encode()), 41)
        loaded = run("systemctl", "show", "-p", "FragmentPath", "--value", name, check=False)
        require(loaded.stdout.strip() in (b"", str(path).encode()), 41)
    if not upgrade:
        write(target, script)
    for name, body in files.items():
        path = system / name
        if not path.exists():
            with path.open("x") as f:
                f.write(body)
            path.chmod(0o644)
    run("systemctl", "daemon-reload")
    for name in files:
        require(run("systemctl", "show", "-p", "DropInPaths", "--value", name).stdout.strip() == b"", 41)
        require(run("systemctl", "show", "-p", "FragmentPath", "--value", name).stdout.decode().strip()
                == str(system / name), 41)
    if upgrade:
        # Stop the old Python process only after checking its unit and overrides.
        # ExecStopPost restores owner-only access. sync() reapplies the registry.
        run("systemctl", "stop", watch_name)
        write(target, script)
    run("systemctl", "enable", "--now", watch_name)
    require(active(watch_name))


def decode(value):
    raw = base64.b64decode(value, validate=True)
    require(len(raw) == 32 and base64.b64encode(raw).decode() == value, 39)
    return raw


def uapi(fields):
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
        conn.settimeout(4)
        conn.connect(f"/var/run/amneziawg/{unit}.sock")
        conn.sendall(("\n".join(fields) + "\n\n").encode())
        with conn.makefile("rb") as stream:
            for _ in range(65536):
                line = stream.readline(4096)
                if line == b"errno=0\n":
                    return
                require(line and b"=" in line)
                yield line.decode().strip().split("=", 1)
    raise RuntimeError()


def peers():
    result = {}
    if kind == "wg":
        require(Path("/sys/class/net", unit, "ifalias").read_text().strip() == "zelyonka-" + unit, 25)
        for line in run("wg", "show", unit, "allowed-ips").stdout.decode().splitlines():
            key, *ips = line.replace(",", " ").split()
            result[key] = [0, ips]
        for line in run("wg", "show", unit, "transfer").stdout.decode().splitlines():
            key, rx, tx = line.split()
            result[key][0] = int(rx) + int(tx)
    else:
        peer = None
        for field, value in uapi(["get=1"]):
            if field == "public_key":
                peer = [0, []]
                result[base64.b64encode(bytes.fromhex(value)).decode()] = peer
            elif peer is not None and field in ("rx_bytes", "tx_bytes"):
                peer[0] += int(value)
            elif peer is not None and field == "allowed_ip":
                peer[1].append(value)
    return result


def authorize(user, ip, enabled):
    if kind == "wg":
        args = ["wg", "set", unit, "peer", user["key"]]
        if enabled:
            run(*args, "preshared-key", "/dev/stdin", "allowed-ips", ip, data=(user["psk"] + "\n").encode())
        else:
            run(*args, "remove")
    else:
        fields = ["set=1", "public_key=" + decode(user["key"]).hex()]
        fields += ["preshared_key=" + decode(user["psk"]).hex(), "allowed_ip=" + ip] if enabled else ["remove=true"]
        list(uapi(fields))


def allowed(u):
    return (u["enabled"] and (not u["limit"] or u["used"] < u["limit"])
            and (not u["expires"] or time.time() < u["expires"]))


def charge(user, count, generation):
    require(type(count) is int and count >= 0)
    old = user["last"] if user.get("generation") == generation else 0
    user["used"] += count - old if count >= old else count
    user.update(last=count, generation=generation)


def wire(users):
    network = (root / "network").read_text().splitlines()
    require("kind=" + kind in network, 25)
    net = ipaddress.ip_network(next(line[4:] for line in network if line.startswith("net=")))
    require(net.version == 4 and net.prefixlen == 24 and net.is_private, 25)
    current = peers()
    generation = run("systemctl", "show", "-p", "InvocationID", "--value", unit + ".service").stdout.decode().strip()
    require(generation)
    for u in users:
        key = u["key"]
        ip = str(net[u["slot"]]) + "/32"
        if key in current:
            count, ips = current[key]
            require(ips == [ip], 39)
            charge(u, count, generation)
            if not allowed(u):
                authorize(u, ip, False)
                u["last"] = 0
        elif allowed(u):
            require(all(ip not in ips for _, ips in current.values()), 39)
            authorize(u, ip, True)
            u.update(last=0, generation=generation)
        u["applied"] = allowed(u)


def stats(port, link_only=False):
    # The port was allocated on loopback. A different local process must not
    # be able to take it while the unit is restarting and report fake usage.
    pid = int(run("systemctl", "show", "-p", "MainPID", "--value", unit + ".service").stdout)
    if pid <= 1:
        raise OSError()
    sockets = set()
    with Path("/proc/net/tcp").open() as table:
        for line in table:
            row = line.split()
            if len(row) >= 10 and row[1] == f"0100007F:{port:04X}" and row[3] == "0A":
                sockets.add("socket:[" + row[9] + "]")
    if len(sockets) != 1:
        raise OSError()
    for fd in Path("/proc", str(pid), "fd").iterdir():
        try:
            if os.readlink(fd) in sockets:
                break
        except FileNotFoundError:
            continue  # An unrelated connection closed while listing fds.
    else:
        raise OSError()
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
    try:
        connection.request("GET", "/stats")
        response = connection.getresponse()
        require(response.status == 200)
        report = json.loads(response.read(262144))
        if link_only:
            return report.get("link")
        return report["keys"]
    finally:
        connection.close()


def room_link():
    # Read the active config from the verified unit. No room ID, key IDs or
    # server error messages leave the host. This path never installs a meter.
    path, _ = override()
    file = root / ("room.json" if path.exists() else "config")
    require(not file.is_symlink() and file.is_file(), 41)
    address = json.loads(file.read_bytes()).get("stats", {}).get("listen", "")
    if not re.fullmatch(r"127\.0\.0\.1:[0-9]{1,5}", address):
        return "unknown"
    port = int(address.split(":")[1])
    require(1024 <= port <= 65535)
    link = stats(port, link_only=True)
    return link if link in ("up", "down", "connecting") else "unknown"


def meeting_config(users):
    config = json.loads((root / "config").read_bytes())
    require(config["auth"]["provider"] == "telemost" and config["mode"] == "srv" and "protocol" not in config, 25)
    owner_key = config["crypto"]["key"]
    keys = [owner_key] + [u["key"] for u in users]
    require(all(re.fullmatch("[a-f0-9]{64}", k) and k != "0" * 64 for k in keys)
            and len({digest(bytes.fromhex(k))[:16] for k in keys}) == len(keys), 39)
    require(all(u["room"] == config["room"]["id"] for u in users), 42)
    return config


def override():
    path = Path("/run/systemd/system", unit + ".service.d", "55-zv-members.conf")
    require(not path.is_symlink() and not path.parent.is_symlink(), 41)
    if path.parent.exists():
        require(path.parent.stat().st_uid == 0 and not path.parent.stat().st_mode & 0o022, 41)
    body = (f"[Service]\nLoadCredential=\nLoadCredential=config:{root}/room.json\n"
            f"BindReadOnlyPaths={root}/room-keys:/run/{unit}/room-keys\n")
    if path.exists():
        require(path.is_file() and path.stat().st_uid == 0 and path.read_bytes() == body.encode(), 41)
    return path, body


def reset_room(restart="try-restart"):
    # Never rewrite the signed base unit or its owner-only config. On reboot
    # the runtime drop-in disappears before any expired keys could be loaded.
    path, _ = override()
    changed = path.exists()
    if changed:
        path.unlink()
        run("systemctl", "daemon-reload")
    require(not (root / "room-keys").is_symlink(), 41)
    for name in ("room.json", "room.applied", "room-keys/active"):
        if (root / name).exists():
            (root / name).unlink()
    if changed:
        # Also reached from the unattended watcher and ExecStopPost. If the
        # engine is no longer trusted, revoke access without starting it.
        try:
            verify_engine()
        except SystemExit:
            run("systemctl", "stop", unit + ".service")
            raise
        run("systemctl", restart, unit + ".service")


def reload_ring(path, service):
    # 0.18 reads crypto.keys_file on SIGHUP. Observe its close of the newly
    # published inode, never journal contents. If inotify is unavailable or
    # the process does not reopen the file, restart with the verified key set.
    try:
        import ctypes
        import select
        import struct
        libc = ctypes.CDLL(None)
        fd = libc.inotify_init1(os.O_CLOEXEC | os.O_NONBLOCK)
        if fd < 0:
            return False
        try:
            close_read = 0x10  # IN_CLOSE_NOWRITE
            watch = libc.inotify_add_watch(fd, os.fsencode(path), close_read)
            if watch < 0:
                return False
            run("systemctl", "kill", "--signal=SIGHUP", service)
            if not select.select([fd], [], [], 3)[0]:
                return False
            source, mask = struct.unpack_from("=iI", os.read(fd, 4096))
            return source == watch and bool(mask & close_read)
        finally:
            os.close(fd)
    except (ImportError, AttributeError, OSError, subprocess.SubprocessError):
        return False


def room_counters(service, port):
    # A provider rejoin can temporarily close /stats. Retry only transport
    # errors, validating the listener owner on every attempt. A broken response
    # or unverified accounting must still suspend access. Never charge a new
    # instance's counters to the previous service invocation.
    deadline = time.monotonic() + 3
    for attempt in range(7):
        generation = run("systemctl", "show", "-p", "InvocationID", "--value", service).stdout.decode().strip()
        require(generation)
        try:
            snapshot = stats(port)
            if run("systemctl", "show", "-p", "InvocationID", "--value", service).stdout.decode().strip() != generation:
                raise OSError()
            return generation, snapshot
        except (OSError, http.client.HTTPException):
            if attempt == 6 or time.monotonic() >= deadline or not active(service):
                raise
            time.sleep(0.5)


def meeting(users):
    config = meeting_config(users)
    service = unit + ".service"
    path, body = override()
    loaded = run("systemctl", "show", "-p", "DropInPaths", "--value", service).stdout.decode().strip()
    require(loaded == (str(path) if path.exists() else ""), 41)
    file = root / "room.json"
    ring = root / "room-keys" / "active"
    require(not file.is_symlink() and not ring.is_symlink() and not ring.parent.is_symlink(), 41)
    previous = json.loads(file.read_bytes()) if path.exists() else {}
    if previous:
        require((root / "room.applied").read_text() == digest(file.read_bytes() + ring.read_bytes()))
        port = int(previous["stats"]["listen"].split(":")[1])
        generation, counters = room_counters(service, port)
        for u in users:
            bucket = counters.get(digest(bytes.fromhex(u["key"]))[:16], {})
            charge(u, bucket.get("up", 0) + bucket.get("down", 0), generation)
    elif "stats" in config:
        port = int(config["stats"]["listen"].split(":")[1])
    else:
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
    keys = [u["key"] for u in users if allowed(u)]
    key_data = ("\n".join([config["crypto"]["key"], *keys]) + "\n").encode()
    config["crypto"] = {"keys_file": f"/run/{unit}/room-keys/active"}
    config["stats"] = {"listen": "127.0.0.1:" + str(port)}
    if not keys and not previous:
        reset_room()
    elif config != previous or ring.read_bytes() != key_data:
        verify_engine()
        write(root / "members.json", json.dumps(users, separators=(",", ":")))
        # root and its parent are root-only (0700). A read-only directory
        # bind *inside* the service namespace grants its DynamicUser access.
        # Bind the directory, not the file, so an atomic rename is visible.
        ring.parent.mkdir(mode=0o700, exist_ok=True)
        ring.parent.chmod(0o711)
        write(ring, key_data, mode=0o444)
        write(file, json.dumps(config, separators=(",", ":")))
        if not path.exists():
            path.parent.mkdir(mode=0o755, exist_ok=True)
            write(path, body)
            run("systemctl", "daemon-reload")
            require(run("systemctl", "show", "-p", "DropInPaths", "--value", service).stdout.decode().strip()
                    == str(path), 41)
        if config != previous or not reload_ring(ring, service):
            verify_engine()
            run("systemctl", "restart", service)
        for _ in range(25):
            time.sleep(0.4)
            try:
                stats(port)
                require(active(service))
                break
            except (OSError, http.client.HTTPException):
                pass
        else:
            raise RuntimeError()
        require(ring.read_bytes() == key_data)
        write(root / "room.applied", digest(file.read_bytes() + key_data))
    for u in users:
        u["applied"] = u["key"] in keys


def change(users, req):
    uid, name = req["id"], req["name"]
    require(re.fullmatch("[0-9a-f]{32}", uid) and 0 < len(name) <= 64 and name.isprintable(), 39)
    require(type(req["enabled"]) is bool and type(req["limit"]) is int and
            0 <= req["limit"] < 2**63 and type(req["expires"]) is int and 0 <= req["expires"] < 253402214400, 39)
    user = next((u for u in users if u["id"] == uid), None)
    if user is None:
        require(req["op"] == "create" and len(users) < 252, 39)
        key = req["key"]
        require(digest(key.encode()) == req["identity"] and all(u["key"] != key for u in users), 39)
        room, slot = "", 0
        if kind == "rtc":
            room = req["room"]
            require(not req["psk"] and re.fullmatch("[a-zA-Z0-9_-]{3,160}", room), 39)
            meeting_config([*users, dict(key=key, room=room)])
        else:
            decode(key)
            decode(req["psk"])
            current = peers()
            require(key not in current, 39)
            taken = {u["slot"] for u in users}
            for _, ips in current.values():
                for ip in ips:
                    if ip.endswith("/32"):
                        taken.add(int(ip.split("/")[0].split(".")[-1]))
            slot = next((n for n in range(3, 255) if n not in taken), None)
            require(slot, 39)
        user = dict(id=uid, identity=req["identity"], key=key, psk=req["psk"], room=room, slot=slot,
                    used=0, last=0, applied=False)
        users.append(user)
    else:
        require(user["identity"] == req["identity"] and user["room"] == req["room"], 39)
        if req["op"] == "create":
            # Retrying after a lost response must not re-enable a disabled account.
            require(req["key"] == user["key"] and req["psk"] == user["psk"], 39)
            return
    user.update(name=name, limit=req["limit"], expires=req["expires"], enabled=req["enabled"])


def reply(users):
    fields = ("id", "identity", "name", "slot", "used", "limit", "expires", "enabled", "applied", "room")
    print(json.dumps([{k: u[k] for k in fields} for u in users], separators=(",", ":")))


def sync(request, reset=False):
    file = root / "members.json"
    with (root / "access.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        users = json.loads(file.read_bytes()) if file.exists() else []
        online = active(unit + ".service")
        failed = root / "meter.failed"
        if reset or kind == "rtc" and not users and not request:
            require(kind == "rtc", 25)
            for u in users:
                u["applied"] = False
            if users:
                write(file, json.dumps(users, separators=(",", ":")))
            reset_room()
            return
        if request:
            require(online or request["op"] == "update" and not request["enabled"], 24)
            change(users, request)
            for u in users:
                u["applied"] = False
            # Persist desired state first so a cancelled SSH command can be reconciled.
            write(file, json.dumps(users, separators=(",", ":")))
            if kind == "rtc" and failed.exists():
                failed.unlink()
        if users:
            if not online or kind == "rtc" and failed.exists():
                for u in users:
                    u["applied"] = False
                if kind == "rtc":
                    write(file, json.dumps(users, separators=(",", ":")))
                    reset_room()
            elif kind == "rtc":
                try:
                    meeting(users)
                except (Exception, SystemExit):
                    # Preserve the owner's access, fail closed for billed users.
                    # Do not keep restarting a broken meeting every five seconds.
                    write(failed, "1")
                    for u in users:
                        u["applied"] = False
                    write(file, json.dumps(users, separators=(",", ":")))
                    reset_room("restart")
                    raise
            else:
                wire(users)
            write(file, json.dumps(users, separators=(",", ":")))
        if request:
            reply(users)


def main():
    global unit, owner, root, kind, engine, watch_name
    os.umask(0o077)
    unit, owner, kind, engine = sys.argv[1:5]
    require(re.fullmatch("zv[0-9a-f]{13}", unit) and re.fullmatch("[0-9a-f]{32}", owner)
            and "zv" + owner[:13] == unit and kind in ("wg", "awg", "rtc")
            and re.fullmatch("[0-9a-f]{64}", engine), 25)
    root = Path("/etc/zelyonka-vpr", unit)
    require(not root.is_symlink() and root.stat().st_uid == 0 and root.stat().st_mode & 0o777 == 0o700
            and (root / "owner").read_text().strip() == owner, 25)
    watch_name = "zv-access-" + unit + ".service"
    require((kind == "rtc") == (not (root / "network").exists()), 25)
    if sys.argv[5:] == ["link"]:
        require(kind == "rtc", 25)
        print(room_link())
        return
    if sys.argv[5:] == ["reset"]:
        sync(None, reset=True)
        return
    if sys.argv[5:] == ["watch"]:
        while True:
            sync(None)
            time.sleep(5)
    existing = root / "access.py"
    require(not existing.is_symlink(), 41)
    if existing.exists():
        require(existing.is_file() and existing.stat().st_uid == 0
                and not existing.stat().st_mode & 0o022, 41)
        installed_hash = digest(existing.read_bytes())
        if installed_hash in LEGACY or (kind != "rtc" and previous_meter(installed_hash)):
            os.execv("/usr/bin/python3", ["/usr/bin/python3", "-I", str(existing), *sys.argv[1:]])
        require(previous_meter(installed_hash) or installed_hash == digest(Path(__file__).read_bytes()), 41)
    request = json.loads(sys.stdin.buffer.read(8192))
    require(request["op"] in ("list", "create", "update"), 39)
    if request["op"] == "list":
        # Read-only refresh. Never bootstrap or repair a service without explicit approval.
        file = root / "members.json"
        if not file.exists():
            reply([])
            return
        require(existing.is_file(), 41)
        require(active(watch_name))
        with (root / "access.lock").open("r") as lock:
            fcntl.flock(lock, fcntl.LOCK_SH)
            reply(json.loads(file.read_bytes()))
        return
    if kind == "rtc":
        verify_engine()
    if request["op"] == "create":
        require(active(unit + ".service"), 24)
    install()
    sync(request)


if __name__ == "__main__":
    try:
        main()
    except Exception:
        # Never pass key material or provider responses into SSH or the journal.
        raise SystemExit(40) from None
