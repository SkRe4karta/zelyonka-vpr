"""Opt-in native input-chain exception for a single managed IPv4 UDP listener."""
import json
import re
import subprocess
import sys

mode, unit, device, port = sys.argv[1:]
table, chain = "@TABLE@", "@CHAIN@"
if not (mode in ("up", "down", "check") and re.fullmatch("zv[0-9a-f]{13}", unit)
        and re.fullmatch(r"[a-zA-Z0-9_.-]{1,15}", device) and port.isdecimal() and 1024 <= int(port) <= 65535):
    raise SystemExit(25)
target = f"inet {table} {chain}"
label = "zelyonka-vpr-" + unit
listing = subprocess.run(["nft", "-j", "list", "chain", "inet", table, chain], capture_output=True, timeout=6)
if listing.returncode:
    raise SystemExit(0 if mode == "down" else 36)
entries = json.loads(listing.stdout)["nftables"]
base = next(item["chain"] for item in entries if "chain" in item)
if base.get("type") != "filter" or base.get("hook") != "input" or base.get("policy") != "drop":
    raise SystemExit(36)
mine = [o["rule"] for o in entries if "rule" in o and o["rule"].get("comment") == label]
if len(mine) > 1:
    raise SystemExit(36)
if mine:
    expr = mine[0]["expr"]
    conditions = {json.dumps(e["match"]["left"], sort_keys=True): e["match"]["right"]
                  for e in expr if "match" in e and e["match"]["op"] == "=="}
    if not (len(conditions) == 3 and len(expr) == 5 and "accept" in expr[-1]
            and conditions.get(json.dumps({"meta": {"key": "iifname"}})) == device
            and conditions.get(json.dumps({"meta": {"key": "nfproto"}})) == "ipv4"
            and conditions.get(json.dumps({"payload": {"field":"dport","protocol":"udp"}})) == int(port)):
        raise SystemExit(36)
    if mode == "down":
        subprocess.run(["nft","delete","rule","inet",table,chain,"handle",str(int(mine[0]["handle"]))],
                       check=True, timeout=6)
elif mode == "up":
    rule = (f'add rule {target} iifname "{device}" meta nfproto ipv4 udp dport {port} '
            f'counter accept comment "{label}"\n')
    subprocess.run(["nft", "-f", "-"], input=rule, text=True, check=True, timeout=6)
elif mode == "check":
    raise SystemExit(36)
