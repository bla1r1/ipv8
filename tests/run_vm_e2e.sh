#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
KERNEL="${VM_KERNEL:-/boot/vmlinuz-linux}"
KREL="$(uname -r)"
KO="$ROOT/kernel/ipv8.ko"
CTL="$ROOT/build/ipv8ctl"
E2E="$ROOT/build/test_vm_e2e"
VETH="/lib/modules/$KREL/kernel/drivers/net/veth.ko.zst"

for f in "$KERNEL" "$KO" "$CTL" "$E2E" "$VETH"; do
  if [[ ! -f "$f" ]]; then
    echo "missing required file: $f" >&2
    exit 1
  fi
done

TMP="$(mktemp -d /tmp/ipv8-e2e.XXXXXX)"
trap 'rm -rf "$TMP"' EXIT

INITRD_DIR="$TMP/root"
mkdir -p "$INITRD_DIR"/{bin,sbin,dev,proc,sys,usr/lib,lib/modules,var/run/netns}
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
copy_libs "$INITRD_DIR/bin/busybox" || true

cp "$KO" "$INITRD_DIR/ipv8.ko"
cp "$CTL" "$INITRD_DIR/bin/ipv8ctl"
cp "$E2E" "$INITRD_DIR/bin/test_vm_e2e"
zstd -dc "$VETH" > "$INITRD_DIR/lib/modules/veth.ko"

cat > "$INITRD_DIR/init" <<'EOF'
#!/bin/sh
export PATH=/bin:/sbin
mount -t devtmpfs devtmpfs /dev
mount -t proc proc /proc
mount -t sysfs sysfs /sys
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

echo "=== Adding IPv8 tunnel routes (FIB is global, added once) ==="
ipv8ctl route add 64513-10.0.0.2/32 via4 192.168.2.1 mode native || fail "route add hostB"
ipv8ctl route add 64512-10.0.0.1/32 via4 192.168.1.1 mode native || fail "route add hostA"
ROUTES="$(ipv8ctl route list)"
echo "$ROUTES"
echo "$ROUTES" | grep -q "64513-10.0.0.2/32" || fail "route list hostB"
echo "$ROUTES" | grep -q "64512-10.0.0.1/32" || fail "route list hostA"

echo "=== Running AF_INET8 echo test (hostB server, hostA client) ==="
/sbin/ip netns exec hostB test_vm_e2e server 64513 10.0.0.2 7777 &
SRV_PID=$!
sleep 1
/sbin/ip netns exec hostA test_vm_e2e client 64512 10.0.0.1 64513 10.0.0.2 7777 || fail "e2e client"
wait "$SRV_PID" || fail "e2e server"
sleep 1

echo "=== Reading kernel stats via Generic Netlink ==="
STATS="$(ipv8ctl stats)"
echo "$STATS"

get_stat() {
  echo "$STATS" | awk -v k="$1:" '$1 == k { print $2 }'
}

TTUN="$(get_stat tx_tun_pkts)"
RTUN="$(get_stat rx_tun_pkts)"

echo "=== Removing routes & unloading ipv8.ko ==="
ipv8ctl route del 64512-10.0.0.1/32 || fail "route del hostA"
ipv8ctl route del 64513-10.0.0.2/32 || fail "route del hostB"
rmmod ipv8 || fail "rmmod ipv8"

echo "=== Kernel dmesg (ipv8) ==="
dmesg | grep -E "ipv8|BUG:|WARNING:|Call Trace|Oops" || true

if dmesg | grep -qE "BUG:|WARNING:|Call Trace|Oops"; then
  echo "=== VM_E2E_FAIL: kernel warning/oops in dmesg ==="
elif [ "${TTUN:-0}" -ge 2 ] && [ "${RTUN:-0}" -ge 2 ]; then
  echo "=== VM_E2E_PASS ==="
else
  echo "=== VM_E2E_FAIL: stats ttun=$TTUN rtun=$RTUN ==="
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
