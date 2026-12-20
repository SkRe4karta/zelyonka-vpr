# Input is the output of ip -o -4 route/addr show. net is our private /24.
# Compare the full networks, including supernets and assigned host addresses.
function cidr(s, parts, addr, n, i) {
    n=split(s,parts,"/")
    if (n>2 || split(parts[1],addr,/[.]/)!=4) exit 28
    prefix=(n==2 ? parts[2] : 32)
    if (prefix !~ /^[0-9]+$/ || prefix>32) exit 28
    value=0
    for (i=1;i<=4;i++) {
        if (addr[i] !~ /^[0-9]+$/ || addr[i]>255) exit 28
        value=value*256+addr[i]
    }
    span=2^(32-prefix)
    start=int(value/span)*span
}
BEGIN {
    cidr(net)
    if (prefix!=24) exit 28
    first=start
    last=first+span-1
}
{
    address=$1
    if ($3=="inet") address=$4
    else if ($1 ~ /^(local|broadcast|blackhole|unreachable|prohibit|throw|anycast|unicast|multicast)$/) address=$2
    if (address=="default" || address=="") next
    if (address !~ /^[0-9]+[.]/) exit 28
    cidr(address)
    if (prefix!=0 && start<=last && start+span>first) exit 28
}
