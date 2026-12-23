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


def require(condition, code=40):
    if not condition:
        raise SystemExit(code)


def digest(value):
    return hashlib.sha256(value).hexdigest()


def write(path, data):
    if isinstance(data, str):
        data = data.encode()
    if path.exists() and path.read_bytes() == data:
        return
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    os.replace(f.name, path)


def run(*args, data=b"", check=True):
    return subprocess.run(args, input=data, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                          check=check, timeout=30)


def active(service):
    return run("systemctl", "is-active", "--quiet", service, check=False).returncode == 0


def install():
    # Keep every file private. Refuse existing units, symlinks, drop-ins and code drift.
    files = {watch_name: f"""[Unit]
Description=zelyonka vpr access {unit}
After={unit}.service

[Service]
Type=simple
UMask=0077
NoNewPrivileges=yes
PrivateTmp=yes
ProtectHome=yes
ExecStart=/usr/bin/python3 -I {root}/access.py {unit} {owner} {kind} {engine} watch
Restart=always
RestartSec=5
StandardOutput=null
StandardError=null

[Install]
WantedBy=multi-user.target
"""}
    if kind == "rtc":
        files[room_name] = f"""[Unit]
Description=zelyonka vpr members {unit}
BindsTo={watch_name}
After={watch_name}

[Service]
DynamicUser=yes
UMask=0077
NoNewPrivileges=yes
PrivateTmp=yes
ProtectHome=yes
PrivateDevices=yes
ProtectSystem=strict
RuntimeDirectory=zv-room-{unit}
LoadCredential=config:{root}/room.json
BindReadOnlyPaths={root}/engine:/run/zv-room-{unit}/engine
ExecStart=/run/zv-room-{unit}/engine %d/config
StandardOutput=null
StandardError=null
"""
    script = Path(__file__).read_bytes()
    target = root / "access.py"
    require(not target.is_symlink() and (not target.exists() or target.read_bytes() == script), 41)
    system = Path("/etc/systemd/system")
    for name, body in files.items():
        path = system / name
        require(not path.is_symlink() and (not path.exists() or
                target.exists() and path.read_bytes() == body.encode()), 41)
        loaded = run("systemctl", "show", "-p", "FragmentPath", "--value", name, check=False)
        require(loaded.stdout.strip() in (b"", str(path).encode()), 41)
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


def stats(port):
    http = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
    try:
        http.request("GET", "/stats")
        response = http.getresponse()
        require(response.status == 200)
        return json.loads(response.read(262144))["keys"]
    finally:
        http.close()


def meeting(users):
    config = json.loads((root / "config").read_bytes())
    require(config["auth"]["provider"] == "telemost" and config["mode"] == "srv" and "protocol" not in config, 25)
    require(users[0]["room"] != config["room"]["id"], 42)
    file = root / "room.json"
    up = active(room_name)
    previous = json.loads(file.read_bytes()) if file.exists() else {}
    if up:
        port = int(previous["stats"]["listen"].split(":")[1])
        generation = run("systemctl", "show", "-p", "InvocationID", "--value", room_name).stdout.decode().strip()
        try:
            counters = stats(port)
            for u in users:
                bucket = counters.get(digest(bytes.fromhex(u["key"]))[:16], {})
                charge(u, bucket.get("up", 0) + bucket.get("down", 0), generation)
        except Exception:
            # Do not keep a metered room open without accounting.
            run("systemctl", "stop", room_name)
            raise
    else:
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
    config["crypto"] = {"keys": [u["key"] for u in users if allowed(u)]}
    config["room"] = {"id": users[0]["room"]}
    config["stats"] = {"listen": "127.0.0.1:" + str(port)}
    if not config["crypto"]["keys"]:
        if up:
            run("systemctl", "stop", room_name)
    elif not up or config != previous:
        require(digest((root / "engine").read_bytes()) == engine, 22)
        if up:
            run("systemctl", "stop", room_name)
        write(file, json.dumps(config, separators=(",", ":")))
        run("systemctl", "start", room_name)
        for _ in range(25):
            time.sleep(0.4)
            try:
                stats(port)
                require(active(room_name))
                break
            except (OSError, http.client.HTTPException):
                pass
        else:
            run("systemctl", "stop", room_name)
            raise RuntimeError()
    for u in users:
        u["applied"] = allowed(u)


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
            require(re.fullmatch("[a-f0-9]{64}", key) and not req["psk"], 39)
            require(re.fullmatch("[a-zA-Z0-9_-]{3,160}", room) and
                    (not users or room == users[0]["room"]) and
                    room != json.loads((root / "config").read_bytes())["room"]["id"], 42)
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


def sync(request):
    file = root / "members.json"
    with (root / "access.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        users = json.loads(file.read_bytes()) if file.exists() else []
        online = active(unit + ".service")
        if request:
            require(online or request["op"] == "update" and not request["enabled"], 24)
            change(users, request)
            for u in users:
                u["applied"] = False
            # Persist desired state first so a cancelled SSH command can be reconciled.
            write(file, json.dumps(users, separators=(",", ":")))
        if users:
            if not online:
                if kind == "rtc" and active(room_name):
                    run("systemctl", "stop", room_name)
                for u in users:
                    u["applied"] = False
            elif kind == "rtc":
                meeting(users)
            else:
                wire(users)
            write(file, json.dumps(users, separators=(",", ":")))
        if request:
            reply(users)


def main():
    global unit, owner, root, kind, engine, watch_name, room_name
    os.umask(0o077)
    unit, owner, kind, engine = sys.argv[1:5]
    require(re.fullmatch("zv[0-9a-f]{13}", unit) and re.fullmatch("[0-9a-f]{32}", owner)
            and "zv" + owner[:13] == unit and kind in ("wg", "awg", "rtc")
            and re.fullmatch("[0-9a-f]{64}", engine), 25)
    root = Path("/etc/zelyonka-vpr", unit)
    require(not root.is_symlink() and root.stat().st_uid == 0 and root.stat().st_mode & 0o777 == 0o700
            and (root / "owner").read_text().strip() == owner, 25)
    watch_name = "zv-access-" + unit + ".service"
    room_name = "zv-room-" + unit + ".service"
    require((kind == "rtc") == (not (root / "network").exists()), 25)
    if sys.argv[5:] == ["watch"]:
        while True:
            sync(None)
            time.sleep(5)
    request = json.loads(sys.stdin.buffer.read(8192))
    require(request["op"] in ("list", "create", "update"), 39)
    if request["op"] == "list":
        # Read-only refresh. Never bootstrap or repair a service without explicit approval.
        file = root / "members.json"
        if not file.exists():
            reply([])
            return
        require(active(watch_name))
        with (root / "access.lock").open("r") as lock:
            fcntl.flock(lock, fcntl.LOCK_SH)
            reply(json.loads(file.read_bytes()))
        return
    if kind == "rtc":
        require(digest((root / "engine").read_bytes()) == engine, 22)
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
