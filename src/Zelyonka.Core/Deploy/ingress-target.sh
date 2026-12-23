# Discover only a native inet input base chain. The IPv4 INPUT chain
# managed through iptables is handled separately by the network hook.
if command -v nft >/dev/null; then
    chains=$(nft -j list chains 2>/dev/null) || exit 36
    if command -v python3 >/dev/null; then
        printf '%s\n' "$chains" | python3 -I -c '
import json, re, sys
targets = []
for item in json.load(sys.stdin)["nftables"]:
    c = item.get("chain", {})
    if (c.get("family"), c.get("hook"), c.get("policy")) != ("inet", "input", "drop"):
        continue
    names = (c["table"], c["name"])
    if c.get("type") != "filter" or not all(re.fullmatch(r"[a-zA-Z][a-zA-Z0-9_]{0,40}", n) for n in names):
        sys.exit(1)
    targets.append("/".join(names))
if len(targets) > 1:
    sys.exit(1)
if targets:
    print("ingress=" + targets[0])
' || exit 43
    elif printf '%s\n' "$chains" | grep -Eq '"policy"[[:space:]]*:[[:space:]]*"drop"'; then
        exit 43
    fi
fi
