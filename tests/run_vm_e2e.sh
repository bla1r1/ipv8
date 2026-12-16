#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
KERNEL="${VM_KERNEL:-/boot/vmlinuz-linux}"
KREL="$(uname -r)"
KO="$ROOT/kernel/ipv8.ko"
CTL="$ROOT/build/ipv8ctl"
E2E="$ROOT/build/test_vm_e2e"
DNS8D="$ROOT/build/dns8d"
XLATE8D="$ROOT/build/xlate8d"
BGP8D="$ROOT/build/bgp8d"
DHCP8D="$ROOT/build/dhcp8d"
VETH="/lib/modules/$KREL/kernel/drivers/net/veth.ko.zst"
VETH_DIR="/lib/modules/$KREL/kernel/drivers/net/veth"

for f in "$KERNEL" "$KO" "$CTL" "$E2E" "$DNS8D" "$XLATE8D" "$BGP8D" "$DHCP8D"; do
  if [[ ! -f "$f" ]]; then
    echo "missing required file: $f" >&2
    exit 1
  fi
done

if [[ -n "${VM_VETH_KO:-}" && -f "${VM_VETH_KO:-}" ]]; then
  VETH_SRC="$VM_VETH_KO"
elif [[ -f "$VETH" ]]; then
  VETH_SRC="$VETH"
elif [[ -f "$VETH_DIR.ko" ]]; then
  VETH_SRC="$VETH_DIR.ko"
elif [[ -f "$VETH_DIR.ko.zst" ]]; then
  VETH_SRC="$VETH_DIR.ko.zst"
else
  echo "missing required file: veth.ko" >&2
  exit 1
fi

TMP="$(mktemp -d /tmp/ipv8-e2e.XXXXXX)"
trap 'rm -rf "$TMP"' EXIT

INITRD_DIR="$TMP/root"
mkdir -p "$INITRD_DIR"/{bin,sbin,dev,proc,sys,tmp,usr/lib,lib/modules,var/run/netns}
ln -s usr/lib "$INITRD_DIR/lib"
ln -s usr/lib "$INITRD_DIR/lib64"
ln -s lib "$INITRD_DIR/usr/lib64"

cp "$(command -v busybox)" "$INITRD_DIR/bin/busybox"
for cmd in sh insmod rmmod mount poweroff reboot dmesg sleep grep awk cat \
           ls sysctl ping hostname; do
  ln -s busybox "$INITRD_DIR/bin/$cmd"
done

copy_libs() {
  local bin="$1"
  ldd "$bin" 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i ~ /^\//) print $i}' | sort -u | while read -r lib; do
    if [[ -f "$lib" ]]; then
      cp -nL "$lib" "$INITRD_DIR/usr/lib/$(basename "$lib")"
    fi
  done
}

# Busybox ash runs its own "ip" builtin, which has no netns support: ship the
# real iproute2 binary (plus its libraries) as /sbin/ip and call it explicitly.
cp -L /bin/ip "$INITRD_DIR/sbin/ip"
copy_libs /bin/ip
copy_libs "$CTL"
copy_libs "$E2E"
copy_libs "$DNS8D"
copy_libs "$XLATE8D"
copy_libs "$BGP8D"
copy_libs "$DHCP8D"
copy_libs "$INITRD_DIR/bin/busybox" || true

cp "$KO" "$INITRD_DIR/ipv8.ko"
cp "$CTL" "$INITRD_DIR/bin/ipv8ctl"
cp "$E2E" "$INITRD_DIR/bin/test_vm_e2e"
cp "$DNS8D" "$INITRD_DIR/bin/dns8d"
cp "$XLATE8D" "$INITRD_DIR/bin/xlate8d"
cp "$BGP8D" "$INITRD_DIR/bin/bgp8d"
cp "$DHCP8D" "$INITRD_DIR/bin/dhcp8d"
if [[ "$VETH_SRC" == *.zst ]]; then
  zstd -dc "$VETH_SRC" > "$INITRD_DIR/lib/modules/veth.ko"
else
  cp "$VETH_SRC" "$INITRD_DIR/lib/modules/veth.ko"
fi

cat > "$INITRD_DIR/init" <<'EOF'
#!/bin/sh
export PATH=/bin:/sbin
mount -t devtmpfs devtmpfs /dev
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mkdir -p /sys/kernel/debug
mount -t debugfs debugfs /sys/kernel/debug 2>/dev/null || true
if [ -w /sys/kernel/debug/kmemleak ]; then
  echo clear > /sys/kernel/debug/kmemleak
fi
exec </dev/console >/dev/console 2>&1

fail() { echo "=== VM_E2E_FAIL: $1 ==="; poweroff -f; }

echo "=== Loading veth.ko and ipv8.ko ==="
insmod /lib/modules/veth.ko || fail "insmod veth"
insmod /ipv8.ko || fail "insmod ipv8"

echo "=== Building hostA <-> router4 <-> hostB topology ==="
/sbin/ip netns add hostA || fail "netns hostA"
/sbin/ip netns add router4 || fail "netns router4"
/sbin/ip netns add hostB || fail "netns hostB"

/sbin/ip link add vethA type veth peer name rA || fail "vethA pair"
/sbin/ip link add vethB type veth peer name rB || fail "vethB pair"

/sbin/ip link set vethA netns hostA || fail "move vethA"
/sbin/ip link set rA netns router4 || fail "move rA"
/sbin/ip link set vethB netns hostB || fail "move vethB"
/sbin/ip link set rB netns router4 || fail "move rB"

/sbin/ip netns exec hostA /sbin/ip link set lo up || fail "hostA lo"
/sbin/ip netns exec hostB /sbin/ip link set lo up || fail "hostB lo"
/sbin/ip netns exec router4 /sbin/ip link set lo up || fail "router4 lo"

/sbin/ip netns exec hostA /sbin/ip addr replace 192.168.1.1/24 dev vethA || fail "hostA addr"
/sbin/ip netns exec hostA /sbin/ip link set vethA up || fail "hostA vethA up"
/sbin/ip netns exec hostA /sbin/ip link set ipv80 up || fail "hostA ipv80"
/sbin/ip netns exec hostA /sbin/ip route replace default via 192.168.1.254 || fail "hostA route"

/sbin/ip netns exec hostB /sbin/ip addr replace 192.168.2.1/24 dev vethB || fail "hostB addr"
/sbin/ip netns exec hostB /sbin/ip link set vethB up || fail "hostB vethB up"
/sbin/ip netns exec hostB /sbin/ip link set ipv80 up || fail "hostB ipv80"
/sbin/ip netns exec hostB /sbin/ip route replace default via 192.168.2.254 || fail "hostB route"

/sbin/ip netns exec router4 /sbin/ip addr replace 192.168.1.254/24 dev rA || fail "router4 rA addr"
/sbin/ip netns exec router4 /sbin/ip link set rA up || fail "router4 rA up"
/sbin/ip netns exec router4 /sbin/ip addr replace 192.168.2.254/24 dev rB || fail "router4 rB addr"
/sbin/ip netns exec router4 /sbin/ip link set rB up || fail "router4 rB up"
/sbin/ip netns exec router4 /bin/sysctl -w net.ipv4.ip_forward=1 || fail "ip_forward"

sleep 1
echo "=== Verifying IPv4 plumbing (hostA -> 192.168.2.1 via router4) ==="
/sbin/ip netns exec hostA /bin/ping -c 3 -W 2 192.168.2.1 || fail "ipv4 ping"

echo "=== Adding per-netns IPv8 tunnel routes ==="
/sbin/ip netns exec hostA ipv8ctl route add 64513-10.0.0.2/32 gw 192.168.2.1 via4 192.168.2.1 mode native || fail "route add hostA"
/sbin/ip netns exec hostB ipv8ctl route add 64512-10.0.0.1/32 via4 192.168.1.1 mode native || fail "route add hostB"
ROUTES_A="$(/sbin/ip netns exec hostA ipv8ctl route list)"
ROUTES_B="$(/sbin/ip netns exec hostB ipv8ctl route list)"
echo "$ROUTES_A"
echo "$ROUTES_A" | grep -q "64513-10.0.0.2/32" || fail "route list hostA"
echo "$ROUTES_A" | grep -q "gw 192.168.2.1" || fail "route list gw hostA"
echo "$ROUTES_A" | grep -q "64512-10.0.0.1/32" && fail "netns leak in hostA"
echo "$ROUTES_B" | grep -q "64512-10.0.0.1/32" || fail "route list hostB"
echo "$ROUTES_B" | grep -q "64513-10.0.0.2/32" && fail "netns leak in hostB"

echo "=== Running AF_INET8 echo test (hostB server, hostA client) ==="
/sbin/ip netns exec hostB test_vm_e2e server 64513 10.0.0.2 7777 &
SRV_PID=$!
sleep 1
/sbin/ip netns exec hostA test_vm_e2e client 64512 10.0.0.1 64513 10.0.0.2 7777 || fail "e2e client"
wait "$SRV_PID" || fail "e2e server"
sleep 1

echo "=== Running AF_INET8 SOCK_STREAM (TCP) echo test via tunnel ==="
/sbin/ip netns exec hostB test_vm_e2e tcp-server 64513 10.0.0.2 7778 &
TCP_SRV_PID=$!
sleep 1
/sbin/ip netns exec hostA test_vm_e2e tcp-client 64512 10.0.0.1 64513 10.0.0.2 7778 || fail "e2e tcp client"
wait "$TCP_SRV_PID" || fail "e2e tcp server"
sleep 1

echo "=== Reading kernel stats via Generic Netlink ==="
STATS_A="$(/sbin/ip netns exec hostA ipv8ctl stats)"
STATS_B="$(/sbin/ip netns exec hostB ipv8ctl stats)"
echo "$STATS_A"

get_stat() {
  echo "$1" | awk -v k="$2:" '$1 == k { print $2 }'
}

TTUN=$(( $(get_stat "$STATS_A" tx_tun_pkts) + $(get_stat "$STATS_B" tx_tun_pkts) ))
RTUN=$(( $(get_stat "$STATS_A" rx_tun_pkts) + $(get_stat "$STATS_B" rx_tun_pkts) ))

/sbin/ip netns exec hostA ipv8ctl route del 64513-10.0.0.2/32 || fail "route del hostA"
/sbin/ip netns exec hostB ipv8ctl route del 64512-10.0.0.1/32 || fail "route del hostB"

echo "=== Native veth test (no IPv4, no tunnel) ==="
/sbin/ip netns add natA || fail "netns natA"
/sbin/ip netns add natB || fail "netns natB"
/sbin/ip link add natv0 type veth peer name natv1 || fail "nat veth pair"
/sbin/ip link set natv0 netns natA || fail "move natv0"
/sbin/ip link set natv1 netns natB || fail "move natv1"
/sbin/ip netns exec natA /sbin/ip link set dev natv0 address 02:aa:bb:00:00:01 || fail "natA mac"
/sbin/ip netns exec natB /sbin/ip link set dev natv1 address 02:aa:bb:00:00:02 || fail "natB mac"
/sbin/ip netns exec natA /sbin/ip link set natv0 up || fail "natA natv0 up"
/sbin/ip netns exec natB /sbin/ip link set natv1 up || fail "natB natv1 up"
/sbin/ip netns exec natA /sbin/ip link set lo up || fail "natA lo"
/sbin/ip netns exec natB /sbin/ip link set lo up || fail "natB lo"

# Native ETH_P_IPV8 forwarding over plain Ethernet: no IPv4 address, no via4.
/sbin/ip netns exec natA ipv8ctl neigh add 64513-10.0.0.2 lladdr 02:aa:bb:00:00:02 dev natv0 || fail "nat neigh add A"
/sbin/ip netns exec natB ipv8ctl neigh add 64512-10.0.0.1 lladdr 02:aa:bb:00:00:01 dev natv1 || fail "nat neigh add B"
/sbin/ip netns exec natA ipv8ctl route add 64513-10.0.0.2/32 dev natv0 mode native || fail "nat route add A"
/sbin/ip netns exec natB ipv8ctl route add 64512-10.0.0.1/32 dev natv1 mode native || fail "nat route add B"

/sbin/ip netns exec natB test_vm_e2e server 64513 10.0.0.2 8888 &
NAT_SRV_PID=$!
sleep 1
/sbin/ip netns exec natA test_vm_e2e client 64512 10.0.0.1 64513 10.0.0.2 8888 || fail "native veth client"
wait "$NAT_SRV_PID" || fail "native veth server"
sleep 1

/sbin/ip netns exec natB test_vm_e2e tcp-server 64513 10.0.0.2 8889 &
NAT_TCP_PID=$!
sleep 1
/sbin/ip netns exec natA test_vm_e2e tcp-client 64512 10.0.0.1 64513 10.0.0.2 8889 || fail "native veth tcp client"
wait "$NAT_TCP_PID" || fail "native veth tcp server"
sleep 1

# The native exchange must have produced fresh IPv8 traffic (tx_packets).
NATIVE_STATS="$(/sbin/ip netns exec natA ipv8ctl stats)"
echo "$NATIVE_STATS"
NATIVE="$(echo "$NATIVE_STATS" | awk '$1 == "tx_packets:" { print $2 }')"
NATIVE="${NATIVE:-0}"
echo "native veth tx_packets=$NATIVE"
[ "$NATIVE" -ge 1 ] || fail "native veth tx_packets"

echo "=== Removing native veth routes/neigh ==="
/sbin/ip netns exec natA ipv8ctl route del 64513-10.0.0.2/32 || fail "nat route del A"
/sbin/ip netns exec natB ipv8ctl route del 64512-10.0.0.1/32 || fail "nat route del B"
/sbin/ip netns exec natA ipv8ctl neigh del 64513-10.0.0.2 dev natv0 || fail "nat neigh del A"
/sbin/ip netns exec natB ipv8ctl neigh del 64512-10.0.0.1 dev natv1 || fail "nat neigh del B"

echo "=== Dynamic ARP8 test (no static neigh entries) ==="
/sbin/ip netns exec natA ipv8ctl addr add 64512-10.0.0.1/24 dev natv0 || fail "arp8 addr A"
/sbin/ip netns exec natB ipv8ctl addr add 64513-10.0.0.2/24 dev natv1 || fail "arp8 addr B"
/sbin/ip netns exec natA ipv8ctl route add 64513-10.0.0.2/32 dev natv0 mode native || fail "arp8 route A"
/sbin/ip netns exec natB ipv8ctl route add 64512-10.0.0.1/32 dev natv1 mode native || fail "arp8 route B"

/sbin/ip netns exec natB test_vm_e2e server 64513 10.0.0.2 8890 &
ARP8_SRV_PID=$!
sleep 1
/sbin/ip netns exec natA test_vm_e2e client 64512 10.0.0.1 64513 10.0.0.2 8890 || fail "arp8 client"
wait "$ARP8_SRV_PID" || fail "arp8 server"
/sbin/ip netns exec natA ipv8ctl neigh list | grep -q "64513-10.0.0.2 lladdr 02:aa:bb:00:00:02" || fail "arp8 neigh A"
/sbin/ip netns exec natA ipv8ctl route del 64513-10.0.0.2/32 || fail "arp8 route del A"
/sbin/ip netns exec natB ipv8ctl route del 64512-10.0.0.1/32 || fail "arp8 route del B"
/sbin/ip netns exec natA ipv8ctl addr del 64512-10.0.0.1/24 dev natv0 || fail "arp8 addr del A"
/sbin/ip netns exec natB ipv8ctl addr del 64513-10.0.0.2/24 dev natv1 || fail "arp8 addr del B"

echo "=== Fragmentation + reassembly test (mtu 500, 900B UDP payload) ==="
/sbin/ip netns exec natA /sbin/ip link set dev natv0 mtu 500 || fail "natv0 mtu 500"
/sbin/ip netns exec natB /sbin/ip link set dev natv1 mtu 500 || fail "natv1 mtu 500"
/sbin/ip netns exec natA ipv8ctl neigh add 64513-10.0.0.2 lladdr 02:aa:bb:00:00:02 dev natv0 || fail "frag neigh A"
/sbin/ip netns exec natA ipv8ctl route add 64513-10.0.0.2/32 dev natv0 mode native || fail "frag route A"
BEFORE_RX="$(/sbin/ip netns exec natB ipv8ctl stats | awk '$1 == "rx_packets:" { print $2 }')"
/sbin/ip netns exec natB test_vm_e2e v8-frag-srv 64513 10.0.0.2 8891 &
FRAG_SRV_PID=$!
sleep 1
/sbin/ip netns exec natA test_vm_e2e v8-frag 64512 10.0.0.1 64513 10.0.0.2 8891 || fail "v8-frag"
wait "$FRAG_SRV_PID" || fail "v8-frag-srv"
AFTER_RX="$(/sbin/ip netns exec natB ipv8ctl stats | awk '$1 == "rx_packets:" { print $2 }')"
FRAG_DELTA=$((AFTER_RX - BEFORE_RX))
echo "natB received $FRAG_DELTA IPv8 fragments"
[ "$FRAG_DELTA" -ge 2 ] || fail "expected >= 2 fragments, got $FRAG_DELTA"

echo "=== PMTUD DF=1 test (mtu 500 -> ICMP_FRAG_NEEDED mtu 488) ==="
/sbin/ip netns exec natB /bin/sysctl -w net.ipv8.ip_forward=1 || fail "natB ip_forward=1"
/sbin/ip netns add natC || fail "netns natC"
/sbin/ip link add natv2 type veth peer name natv3 || fail "nat2 veth pair"
/sbin/ip link set natv2 netns natB || fail "move natv2"
/sbin/ip link set natv3 netns natC || fail "move natv3"
/sbin/ip netns exec natB /sbin/ip link set dev natv2 address 02:aa:bb:00:00:03 || fail "natB2 mac"
/sbin/ip netns exec natC /sbin/ip link set dev natv3 address 02:aa:bb:00:00:04 || fail "natC mac"
/sbin/ip netns exec natB /sbin/ip link set dev natv2 mtu 500 up || fail "natv2 mtu 500"
/sbin/ip netns exec natC /sbin/ip link set dev natv3 mtu 500 up || fail "natv3 up"
/sbin/ip netns exec natB ipv8ctl neigh add 64514-10.0.0.3 lladdr 02:aa:bb:00:00:04 dev natv2 || fail "pmtud neigh B->C"
/sbin/ip netns exec natB ipv8ctl route add 64514-10.0.0.3/32 dev natv2 mode native || fail "pmtud route B->C"
/sbin/ip netns exec natB ipv8ctl neigh add 64512-10.0.0.1 lladdr 02:aa:bb:00:00:01 dev natv1 || fail "pmtud neigh B->A"
/sbin/ip netns exec natB ipv8ctl route add 64512-10.0.0.1/32 dev natv1 mode native || fail "pmtud route B->A"
/sbin/ip netns exec natA /sbin/ip link set dev natv0 mtu 1500 || fail "natv0 mtu 1500"
/sbin/ip netns exec natB /sbin/ip link set dev natv1 mtu 1500 || fail "natv1 mtu 1500"
/sbin/ip netns exec natA test_vm_e2e v8-pmtud-df natv0 02:aa:bb:00:00:02 64512 10.0.0.1 64514 10.0.0.3 488 || fail "v8-pmtud-df"

/sbin/ip netns del natA || fail "netns del natA"
/sbin/ip netns del natB || fail "netns del natB"
/sbin/ip netns del natC || fail "netns del natC"

echo "=== Confirmed IPv4-only neighbor fallback test (§7.4) ==="
/sbin/ip netns add v4A || fail "netns v4A"
/sbin/ip netns add v4B || fail "netns v4B"
/sbin/ip link add v4v0 type veth peer name v4v1 || fail "v4 veth pair"
/sbin/ip link set v4v0 netns v4A || fail "move v4v0"
/sbin/ip link set v4v1 netns v4B || fail "move v4v1"
/sbin/ip netns exec v4A /sbin/ip addr replace 192.168.50.1/24 dev v4v0 || fail "v4A addr"
/sbin/ip netns exec v4B /sbin/ip addr replace 192.168.50.2/24 dev v4v1 || fail "v4B addr"
/sbin/ip netns exec v4A /sbin/ip link set v4v0 up || fail "v4A up"
/sbin/ip netns exec v4B /sbin/ip link set v4v1 up || fail "v4B up"
/sbin/ip netns exec v4A ipv8ctl addr add 64512-192.168.50.1/24 dev v4v0 || fail "v4A ipv8 addr"
/sbin/ip netns exec v4A ipv8ctl route add 0-192.168.50.2/32 dev v4v0 mode native || fail "v4A ipv8 route"

/sbin/ip netns exec v4B test_vm_e2e v4-server 192.168.50.2 9999 &
V4_SRV_PID=$!
sleep 1
/sbin/ip netns exec v4A test_vm_e2e v8-send 64512 192.168.50.1 0 192.168.50.2 9999 || fail "v4 fallback send"
wait "$V4_SRV_PID" || fail "v4 fallback server"
/sbin/ip netns exec v4A ipv8ctl neigh list | grep -q "0-192.168.50.2 .*flags 0x6" || fail "v4only neigh flag"
/sbin/ip netns del v4A || fail "netns del v4A"
/sbin/ip netns del v4B || fail "netns del v4B"

echo "=== 5-node real-world test: clientA <-> ipv8R1 <-> coreV4 <-> ipv8R2 <-> clientB ==="
/sbin/ip netns add clientA || fail "netns clientA"
/sbin/ip netns add ipv8R1 || fail "netns ipv8R1"
/sbin/ip netns add coreV4 || fail "netns coreV4"
/sbin/ip netns add ipv8R2 || fail "netns ipv8R2"
/sbin/ip netns add clientB || fail "netns clientB"

/sbin/ip link add cA0 type veth peer name r1A || fail "veth cA0-r1A"
/sbin/ip link add r1C type veth peer name cR1 || fail "veth r1C-cR1"
/sbin/ip link add cR2 type veth peer name r2C || fail "veth cR2-r2C"
/sbin/ip link add r2B type veth peer name cB0 || fail "veth r2B-cB0"

/sbin/ip link set cA0 netns clientA && /sbin/ip link set r1A netns ipv8R1 || fail "move cA-r1"
/sbin/ip link set r1C netns ipv8R1 && /sbin/ip link set cR1 netns coreV4 || fail "move r1-core"
/sbin/ip link set cR2 netns coreV4 && /sbin/ip link set r2C netns ipv8R2 || fail "move core-r2"
/sbin/ip link set r2B netns ipv8R2 && /sbin/ip link set cB0 netns clientB || fail "move r2-cB"

for ns in clientA ipv8R1 coreV4 ipv8R2 clientB; do
  /sbin/ip netns exec "$ns" /sbin/ip link set lo up || fail "$ns lo"
done
/sbin/ip netns exec clientA /sbin/ip link set cA0 up || fail "cA0 up"
/sbin/ip netns exec ipv8R1 /sbin/ip link set r1A up || fail "r1A up"
/sbin/ip netns exec ipv8R1 /sbin/ip link set r1C up || fail "r1C up"
/sbin/ip netns exec coreV4 /sbin/ip link set cR1 up || fail "cR1 up"
/sbin/ip netns exec coreV4 /sbin/ip link set cR2 up || fail "cR2 up"
/sbin/ip netns exec ipv8R2 /sbin/ip link set r2C up || fail "r2C up"
/sbin/ip netns exec ipv8R2 /sbin/ip link set r2B up || fail "r2B up"
/sbin/ip netns exec clientB /sbin/ip link set cB0 up || fail "cB0 up"

# Pure IPv4 core plumbing (coreV4 has zero IPv8 config)
/sbin/ip netns exec ipv8R1 /sbin/ip addr replace 192.168.10.1/24 dev r1C || fail "r1C addr"
/sbin/ip netns exec ipv8R1 /sbin/ip route replace default via 192.168.10.254 || fail "r1 def"
/sbin/ip netns exec coreV4 /sbin/ip addr replace 192.168.10.254/24 dev cR1 || fail "cR1 addr"
/sbin/ip netns exec coreV4 /sbin/ip addr replace 192.168.20.254/24 dev cR2 || fail "cR2 addr"
/sbin/ip netns exec coreV4 /bin/sysctl -w net.ipv4.ip_forward=1 || fail "coreV4 v4 fwd"
/sbin/ip netns exec ipv8R2 /sbin/ip addr replace 192.168.20.2/24 dev r2C || fail "r2C addr"
/sbin/ip netns exec ipv8R2 /sbin/ip route replace default via 192.168.20.254 || fail "r2 def"

# IPv8 routers forwarding + 8-over-4 peering across coreV4
/sbin/ip netns exec ipv8R1 /bin/sysctl -w net.ipv8.ip_forward=1 || fail "ipv8R1 v8 fwd"
/sbin/ip netns exec ipv8R2 /bin/sysctl -w net.ipv8.ip_forward=1 || fail "ipv8R2 v8 fwd"

# Client <-> Router native ETH_P_IPV8 (no IPv4 on clients, dynamic ARP8)
/sbin/ip netns exec clientA ipv8ctl addr add 64512-10.0.0.1/24 dev cA0 || fail "cA addr"
/sbin/ip netns exec ipv8R1 ipv8ctl addr add 64512-10.0.0.254/24 dev r1A || fail "r1A addr"
/sbin/ip netns exec clientA ipv8ctl route add 0-0.0.0.0/0 gw 10.0.0.254 dev cA0 mode native || fail "cA def"
/sbin/ip netns exec ipv8R1 ipv8ctl route add 64512-10.0.0.1/32 dev r1A mode native || fail "r1->cA"
/sbin/ip netns exec ipv8R1 ipv8ctl route add 64513-10.0.0.2/32 via4 192.168.20.2 mode native || fail "r1->r2"

/sbin/ip netns exec clientB ipv8ctl addr add 64513-10.0.0.2/24 dev cB0 || fail "cB addr"
/sbin/ip netns exec ipv8R2 ipv8ctl addr add 64513-10.0.0.254/24 dev r2B || fail "r2B addr"
/sbin/ip netns exec clientB ipv8ctl route add 0-0.0.0.0/0 gw 10.0.0.254 dev cB0 mode native || fail "cB def"
/sbin/ip netns exec ipv8R2 ipv8ctl route add 64513-10.0.0.2/32 dev r2B mode native || fail "r2->cB"
/sbin/ip netns exec ipv8R2 ipv8ctl route add 64512-10.0.0.1/32 via4 192.168.10.1 mode native || fail "r2->r1"

# Verify UDP and TCP across (clientA -> ipv8R1 -> coreV4 -> ipv8R2 -> clientB)
/sbin/ip netns exec clientB test_vm_e2e server 64513 10.0.0.2 7001 &
P5_UDP=$!
sleep 1
/sbin/ip netns exec clientA test_vm_e2e client 64512 10.0.0.1 64513 10.0.0.2 7001 || fail "5node udp client"
wait "$P5_UDP" || fail "5node udp server"

/sbin/ip netns exec clientB test_vm_e2e tcp-server 64513 10.0.0.2 7002 &
P5_TCP=$!
sleep 1
/sbin/ip netns exec clientA test_vm_e2e tcp-client 64512 10.0.0.1 64513 10.0.0.2 7002 || fail "5node tcp client"
wait "$P5_TCP" || fail "5node tcp server"

R1_FWD="$(/sbin/ip netns exec ipv8R1 ipv8ctl stats | awk '$1 == "fwd_packets:" { print $2 }')"
R2_FWD="$(/sbin/ip netns exec ipv8R2 ipv8ctl stats | awk '$1 == "fwd_packets:" { print $2 }')"
echo "5-node forwarding: ipv8R1 fwd_packets=$R1_FWD, ipv8R2 fwd_packets=$R2_FWD"
[ "${R1_FWD:-0}" -ge 4 ] && [ "${R2_FWD:-0}" -ge 4 ] || fail "5node fwd_packets"

echo "=== Adding 2nd client (clientA2 = 64514-10.0.0.1, same LA 10.0.0.1, NO NAT!) ==="
/sbin/ip netns add clientA2 || fail "netns clientA2"
/sbin/ip link add cA2 type veth peer name r1A2 || fail "veth cA2-r1A2"
/sbin/ip link set cA2 netns clientA2 && /sbin/ip link set r1A2 netns ipv8R1 || fail "move cA2-r1A2"
/sbin/ip netns exec clientA2 /sbin/ip link set lo up || fail "clientA2 lo"
/sbin/ip netns exec clientA2 /sbin/ip link set cA2 up || fail "cA2 up"
/sbin/ip netns exec ipv8R1 /sbin/ip link set r1A2 up || fail "r1A2 up"

/sbin/ip netns exec clientA2 ipv8ctl addr add 64514-10.0.0.1/24 dev cA2 || fail "cA2 addr"
/sbin/ip netns exec ipv8R1 ipv8ctl addr add 64514-10.0.0.254/24 dev r1A2 || fail "r1A2 addr"
/sbin/ip netns exec clientA2 ipv8ctl route add 0-0.0.0.0/0 gw 10.0.0.254 dev cA2 mode native || fail "cA2 def"
/sbin/ip netns exec ipv8R1 ipv8ctl route add 64514-10.0.0.1/32 dev r1A2 mode native || fail "r1->cA2"
/sbin/ip netns exec ipv8R2 ipv8ctl route add 64514-10.0.0.1/32 via4 192.168.10.1 mode native || fail "r2->cA2"

/sbin/ip netns exec clientB test_vm_e2e server 64513 10.0.0.2 7003 64514 10.0.0.1 &
P6_UDP=$!
sleep 1
/sbin/ip netns exec clientA2 test_vm_e2e client 64514 10.0.0.1 64513 10.0.0.2 7003 || fail "6node udp clientA2"
wait "$P6_UDP" || fail "6node udp server"

/sbin/ip netns exec clientB test_vm_e2e tcp-server 64513 10.0.0.2 7004 &
P6_TCP=$!
sleep 1
/sbin/ip netns exec clientA2 test_vm_e2e tcp-client 64514 10.0.0.1 64513 10.0.0.2 7004 || fail "6node tcp clientA2"
wait "$P6_TCP" || fail "6node tcp server"

echo "=== 64 KB multi-segment TCP stream test across 5-node IPv4-core topology ==="
/sbin/ip netns exec clientB test_vm_e2e tcp-stream-srv 64513 10.0.0.2 7005 &
P6_STR=$!
sleep 1
/sbin/ip netns exec clientA test_vm_e2e tcp-stream-cli 64512 10.0.0.1 64513 10.0.0.2 7005 || fail "64k tcp stream cli"
wait "$P6_STR" || fail "64k tcp stream srv"

echo "=== Border outside interface test (§10.3: block 127.x egress) ==="
/sbin/ip netns exec clientA ipv8ctl dev set cA0 outside on || fail "dev outside on"
/sbin/ip netns exec clientA ipv8ctl route add 127.10.0.1-10.0.0.99/32 gw 10.0.0.254 dev cA0 mode native || fail "border route add"
if /sbin/ip netns exec clientA test_vm_e2e v8-send 127.10.0.1 10.0.0.1 127.10.0.1 10.0.0.99 7006 2>/dev/null; then
  fail "outside interface allowed 127.x egress"
fi
/sbin/ip netns exec clientA ipv8ctl dev set cA0 outside off || fail "dev outside off"

echo "=== Userspace daemons E2E: bgp8d, xlate8d, dns8d ==="
/sbin/ip netns exec ipv8R2 bgp8d --listen 192.168.20.2:1790 --asn 64513 --nh4 192.168.20.2 --dev r2C --export 64588-10.88.0.0/24 &
P_BGP2=$!
/sbin/ip netns exec ipv8R1 bgp8d --connect 192.168.20.2:1790 --asn 64512 --nh4 192.168.10.1 --dev r1C --export 64577-10.77.0.0/24 || fail "bgp8d r1"
wait "$P_BGP2" || fail "bgp8d r2"
/sbin/ip netns exec ipv8R1 ipv8ctl route list | grep -q "64588-10.88.0.0/24.*via4 192.168.20.2" || fail "bgp8d r1 route"
/sbin/ip netns exec ipv8R2 ipv8ctl route list | grep -q "64577-10.77.0.0/24.*via4 192.168.10.1" || fail "bgp8d r2 route"

/sbin/ip netns exec ipv8R1 xlate8d --rule 64599-10.99.0.0/24,dev=r1C,via4=192.168.20.2,mode=native --max-events 1 &
P_XL=$!
sleep 1
/sbin/ip netns exec clientA test_vm_e2e v8-send 64512 10.0.0.1 64599 10.99.0.1 7007 2>/dev/null || true
wait "$P_XL" || fail "xlate8d upcall"
/sbin/ip netns exec ipv8R1 ipv8ctl route list | grep -q "64599-10.99.0.0/24.*via4 192.168.20.2" || fail "xlate8d installed route"

cat > /tmp/dns8.zone <<'ZEOF'
local.zone 64512-10.0.0.1
pub.inet 0-8.8.8.8
remote.zone 64513-10.0.0.2
ZEOF
/sbin/ip netns exec clientA dns8d --client-rn 64512 --zone /tmp/dns8.zone --listen 127.0.0.1 --port 5353 --max-queries 3 &
P_DNS=$!
sleep 1
/sbin/ip netns exec clientA test_vm_e2e dns8-query 127.0.0.1 5353 local.zone 10.0.0.1 || fail "dns8d own-rn"
/sbin/ip netns exec clientA test_vm_e2e dns8-query 127.0.0.1 5353 pub.inet 8.8.8.8 || fail "dns8d rn0"
/sbin/ip netns exec clientA test_vm_e2e dns8-query 127.0.0.1 5353 remote.zone 198.18.0.1 || fail "dns8d handle"
wait "$P_DNS" || fail "dns8d exit"

echo "=== RFC 4271 binary BGP8 peering test (bgp8d --rfc4271) ==="
/sbin/ip netns exec ipv8R2 bgp8d --rfc4271 --listen 192.168.20.2:1791 --asn 64513 --nh4 192.168.20.2 --dev r2C --export 64566-10.66.0.0/24 &
P_RFC2=$!
/sbin/ip netns exec ipv8R1 bgp8d --rfc4271 --connect 192.168.20.2:1791 --asn 64512 --nh4 192.168.10.1 --dev r1C --export 64555-10.55.0.0/24 || fail "bgp8d rfc4271 r1"
wait "$P_RFC2" || fail "bgp8d rfc4271 r2"
/sbin/ip netns exec ipv8R1 ipv8ctl route list | grep -q "64566-10.66.0.0/24.*via4 192.168.20.2" || fail "bgp8d rfc4271 r1 route"
/sbin/ip netns exec ipv8R2 ipv8ctl route list | grep -q "64555-10.55.0.0/24.*via4 192.168.10.1" || fail "bgp8d rfc4271 r2 route"

echo "=== Live 4-to-8 / 8-to-4 XLATE8 bridge test (IPv4-only client <-> xlate8d <-> ipv8.ko) ==="
/sbin/ip netns add v4only || fail "netns v4only"
/sbin/ip netns add xlGw || fail "netns xlGw"
/sbin/ip link add v4e0 address 02:dd:00:00:00:01 type veth peer name xlV4 address 02:dd:00:00:00:02 || fail "v4e0 pair"
/sbin/ip link add xlV8 address 02:dd:00:00:00:03 type veth peer name cAx address 02:dd:00:00:00:04 || fail "xlV8 pair"
/sbin/ip link set v4e0 netns v4only && /sbin/ip link set xlV4 netns xlGw || fail "move v4e0-xlV4"
/sbin/ip link set xlV8 netns xlGw && /sbin/ip link set cAx netns clientA || fail "move xlV8-cAx"
/sbin/ip netns exec v4only /sbin/ip link set lo up
/sbin/ip netns exec v4only /sbin/ip link set v4e0 up
/sbin/ip netns exec v4only /sbin/ip addr replace 10.0.0.10/24 dev v4e0
/sbin/ip netns exec v4only /sbin/ip route replace 198.18.0.0/15 via 10.0.0.254 dev v4e0
/sbin/ip netns exec v4only /sbin/ip neigh replace 10.0.0.254 lladdr 02:dd:00:00:00:02 dev v4e0
/sbin/ip netns exec xlGw /sbin/ip link set lo up
/sbin/ip netns exec xlGw /sbin/ip link set xlV4 up
/sbin/ip netns exec xlGw /sbin/ip addr replace 10.0.0.254/24 dev xlV4
/sbin/ip netns exec xlGw /sbin/ip link set xlV8 up
/sbin/ip netns exec clientA /sbin/ip link set cAx up
/sbin/ip netns exec clientA ipv8ctl neigh add 64590-10.0.0.10 lladdr 02:dd:00:00:00:03 dev cAx || fail "cAx neigh"
/sbin/ip netns exec clientA ipv8ctl route add 64590-10.0.0.10/32 dev cAx mode native || fail "cAx route"
/sbin/ip netns exec clientA test_vm_e2e server 64512 10.0.0.1 7010 64590 10.0.0.10 &
P_XSRV=$!
/sbin/ip netns exec xlGw xlate8d --handle 10.0.0.10,198.18.0.1,64512-10.0.0.1 --bridge xlV4,xlV8,64590,02:dd:00:00:00:04,02:dd:00:00:00:01 --max-events 2 &
P_XBR=$!
sleep 1
/sbin/ip netns exec v4only test_vm_e2e v4-udp-echo 198.18.0.1 7010 || fail "v4-udp-echo via xlate8d"
wait "$P_XSRV" || fail "xlate8d v8 server"
wait "$P_XBR" || fail "xlate8d bridge"
/sbin/ip netns del v4only
/sbin/ip netns del xlGw

for ns in clientA clientA2 ipv8R1 coreV4 ipv8R2 clientB; do
  /sbin/ip netns del "$ns" || fail "netns del $ns"
done

echo "=== Unloading ipv8.ko ==="
rmmod ipv8 || fail "rmmod ipv8"

echo "=== Kernel dmesg (ipv8) ==="
dmesg | grep -E "ipv8|BUG:|WARNING:|Call Trace|Oops|KASAN|lockdep|possible circular" || true

KMEMLEAK_OUT=""
if [ -r /sys/kernel/debug/kmemleak ]; then
  echo scan > /sys/kernel/debug/kmemleak
  KMEMLEAK_OUT="$(grep -E "ipv8" /sys/kernel/debug/kmemleak || true)"
  if [ -n "$KMEMLEAK_OUT" ]; then
    echo "=== KMEMLEAK ==="
    cat /sys/kernel/debug/kmemleak
  fi
fi

if dmesg | grep -qE "BUG:|WARNING:|Call Trace|Oops|KASAN:|possible circular|inconsistent lock state"; then
  echo "=== VM_E2E_FAIL: kernel warning/oops in dmesg ==="
elif [ -n "$KMEMLEAK_OUT" ]; then
  echo "=== VM_E2E_FAIL: kmemleak detected ==="
elif [ "${TTUN:-0}" -ge 2 ] && [ "${RTUN:-0}" -ge 2 ] && [ "${NATIVE:-0}" -ge 1 ]; then
  echo "=== VM_E2E_PASS ==="
else
  echo "=== VM_E2E_FAIL: stats ttun=$TTUN rtun=$RTUN native=$NATIVE ==="
fi

poweroff -f
reboot -f
EOF
chmod +x "$INITRD_DIR/init"

(cd "$INITRD_DIR" && find . -print0 | cpio --null -ov --format=newc 2>/dev/null | gzip -1 > "$TMP/initrd.cpio.gz")

KVM_ARGS=(-enable-kvm -cpu host)
if [[ ! -r /dev/kvm || ! -w /dev/kvm ]]; then
  KVM_ARGS=(-cpu max)
fi

LOG="$TMP/vm.log"
set +e
timeout 60 qemu-system-x86_64 \
  "${KVM_ARGS[@]}" \
  -m 512M \
  -display none \
  -monitor none \
  -serial "file:$LOG" \
  -no-reboot \
  -kernel "$KERNEL" \
  -initrd "$TMP/initrd.cpio.gz" \
  -append "console=ttyS0,115200 earlyprintk=serial,ttyS0,115200 panic=-1 nokaslr loglevel=4"
QEMU_RC=$?
set -e

cat "$LOG"
if [[ "$QEMU_RC" -ne 0 ]]; then
  echo "qemu exited with code $QEMU_RC" >&2
  exit "$QEMU_RC"
fi

grep -q "=== VM_E2E_PASS ===" "$LOG"
