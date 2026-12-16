#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
KERNEL="${VM_KERNEL:-/boot/vmlinuz-linux}"
KO="$ROOT/kernel/ipv8.ko"
CTL="$ROOT/build/ipv8ctl"
PKT="$ROOT/build/test_vm_packets"

for f in "$KERNEL" "$KO" "$CTL" "$PKT"; do
  if [[ ! -f "$f" ]]; then
    echo "missing required file: $f" >&2
    exit 1
  fi
done

TMP="$(mktemp -d /tmp/ipv8-vm.XXXXXX)"
trap 'rm -rf "$TMP"' EXIT

INITRD_DIR="$TMP/root"
mkdir -p "$INITRD_DIR"/{bin,sbin,dev,proc,sys,usr/lib}
ln -s usr/lib "$INITRD_DIR/lib"
ln -s usr/lib "$INITRD_DIR/lib64"
ln -s lib "$INITRD_DIR/usr/lib64"

cp "$(command -v busybox)" "$INITRD_DIR/bin/busybox"
for cmd in sh insmod rmmod ip mount poweroff reboot dmesg sleep grep awk cat ls sysctl; do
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

copy_libs "$CTL"
copy_libs "$PKT"
copy_libs "$INITRD_DIR/bin/busybox" || true

cp "$KO" "$INITRD_DIR/ipv8.ko"
cp "$CTL" "$INITRD_DIR/bin/ipv8ctl"
cp "$PKT" "$INITRD_DIR/bin/test_vm_packets"

cat > "$INITRD_DIR/init" <<'EOF'
#!/bin/sh
export PATH=/bin:/sbin
mount -t devtmpfs devtmpfs /dev
mount -t proc proc /proc
mount -t sysfs sysfs /sys
exec </dev/console >/dev/console 2>&1

mkdir -p /sys/kernel/debug
mount -t debugfs debugfs /sys/kernel/debug 2>/dev/null || true
if [ -w /sys/kernel/debug/kmemleak ]; then
  echo clear > /sys/kernel/debug/kmemleak
fi

ip link set lo up
ip addr replace 127.0.0.1/8 dev lo

echo "=== Loading ipv8.ko ==="
insmod /ipv8.ko || { echo "=== VM_TEST_FAIL: insmod ==="; poweroff -f; }
ip link show ipv80 || { echo "=== VM_TEST_FAIL: ipv80 missing ==="; poweroff -f; }

echo "=== Adding 8-in-4 tunnel route ==="
ipv8ctl route add 64512-10.0.0.0/24 via4 127.0.0.1 mode native || { echo "=== VM_TEST_FAIL: route add ==="; poweroff -f; }

echo "=== Listing routes via Generic Netlink dump ==="
ROUTES="$(ipv8ctl route list)"
echo "$ROUTES"
echo "$ROUTES" | grep -q "64512-10.0.0.0/24" || { echo "=== VM_TEST_FAIL: route list missing locator ==="; poweroff -f; }
echo "$ROUTES" | grep -q "127.0.0.1" || { echo "=== VM_TEST_FAIL: route list missing tunnel v4 ==="; poweroff -f; }

echo "=== Resolving a route via IPV8_CMD_ROUTE_GET ==="
RG="$(ipv8ctl route get 64512-10.0.0.5)"
echo "$RG"
echo "$RG" | grep -q "route:     64512-10.0.0.0/24" || { echo "=== VM_TEST_FAIL: route get locator ==="; poweroff -f; }
echo "$RG" | grep -q "via4:      127.0.0.1" || { echo "=== VM_TEST_FAIL: route get via4 ==="; poweroff -f; }
echo "$RG" | grep -q "mode:      native" || { echo "=== VM_TEST_FAIL: route get mode ==="; poweroff -f; }
if ipv8ctl route get 64599-10.0.0.5 2>/dev/null; then
  echo "=== VM_TEST_FAIL: route get matched a bogus RN ==="
  poweroff -f
fi

echo "=== Adding VRF forwarding route ==="
ipv8ctl route add 64513-10.0.0.0/24 dev lo mode vrf || { echo "=== VM_TEST_FAIL: vrf route add ==="; poweroff -f; }
ROUTES="$(ipv8ctl route list)"
echo "$ROUTES"
echo "$ROUTES" | grep -q "64513-10.0.0.0/24 mode vrf" || { echo "=== VM_TEST_FAIL: vrf route list ==="; poweroff -f; }

echo "=== Verifying net.ipv8.ip_forward & per-RN / wildcard FIB rules ==="
FWD_DEFAULT="$(cat /proc/sys/net/ipv8/ip_forward)"
[ "$FWD_DEFAULT" = "0" ] || { echo "=== VM_TEST_FAIL: ip_forward default=$FWD_DEFAULT ==="; poweroff -f; }

# 224.x / 255.x system RNs must be rejected at route add time
if ipv8ctl route add 224.0.0.1-10.0.0.0/24 via4 127.0.0.1 2>/dev/null; then
  echo "=== VM_TEST_FAIL: accepted 224.x route ==="
  poweroff -f
fi
if ipv8ctl route add 255.255.255.255-10.0.0.0/24 via4 127.0.0.1 2>/dev/null; then
  echo "=== VM_TEST_FAIL: accepted 255.x route ==="
  poweroff -f
fi

# Master default route 0-0.0.0.0/0
ipv8ctl route add 0-0.0.0.0/0 via4 127.0.0.9 mode native || { echo "=== VM_TEST_FAIL: master default add ==="; poweroff -f; }
RG="$(ipv8ctl route get 64599-8.8.8.8)"
echo "$RG" | grep -q "via4:      127.0.0.9" || { echo "=== VM_TEST_FAIL: public RN did not fall back to master default ==="; poweroff -f; }

# 222.x (Scoped) and 201.x (Route Connect) must NOT leak to master default
ipv8ctl route add 222.1.2.3-10.1.0.0/16 via4 127.0.0.2 mode native || { echo "=== VM_TEST_FAIL: scoped route add ==="; poweroff -f; }
ipv8ctl route add 201.0.251.244-100.64.0.0/30 via4 127.0.0.3 mode native || { echo "=== VM_TEST_FAIL: route-connect add ==="; poweroff -f; }
if ipv8ctl route get 222.1.2.3-192.0.2.1 2>/dev/null; then
  echo "=== VM_TEST_FAIL: 222.x leaked into master default ==="
  poweroff -f
fi
if ipv8ctl route get 222.9.9.9-10.1.0.5 2>/dev/null; then
  echo "=== VM_TEST_FAIL: 222.9.9.9 leaked into 222.1.2.3 or master ==="
  poweroff -f
fi
if ipv8ctl route get 201.0.251.244-8.8.8.8 2>/dev/null; then
  echo "=== VM_TEST_FAIL: 201.x leaked into master default ==="
  poweroff -f
fi

# Per-octet wildcard RN for 127.x (Private), 222.x (Scoped), 200.x (RINE)
ipv8ctl route add '127.10.*.*-10.20.0.0/16' via4 127.0.0.4 mode native || { echo "=== VM_TEST_FAIL: 127.x wildcard add ==="; poweroff -f; }
ipv8ctl route add 127.10.60.10-10.20.30.0/24 via4 127.0.0.5 mode native || { echo "=== VM_TEST_FAIL: 127.x exact add ==="; poweroff -f; }
ipv8ctl route add '200.5.*.*-198.51.100.0/24' via4 127.0.0.6 mode native || { echo "=== VM_TEST_FAIL: 200.x wildcard add ==="; poweroff -f; }
ipv8ctl route add '222.50.*.*-172.16.0.0/16' via4 127.0.0.7 mode native || { echo "=== VM_TEST_FAIL: 222.x wildcard add ==="; poweroff -f; }

ipv8ctl route get 127.10.60.10-10.20.30.1 | grep -q "via4:      127.0.0.5" || { echo "=== VM_TEST_FAIL: exact RN did not beat wildcard ==="; poweroff -f; }
ipv8ctl route get 127.10.99.1-10.20.30.1 | grep -q "via4:      127.0.0.4" || { echo "=== VM_TEST_FAIL: 127.x wildcard match failed ==="; poweroff -f; }
ipv8ctl route get 127.10.99.1-8.8.8.8 | grep -q "via4:      127.0.0.9" || { echo "=== VM_TEST_FAIL: 127.x did not fall back to master default ==="; poweroff -f; }
ipv8ctl route get 200.5.3.7-198.51.100.20 | grep -q "via4:      127.0.0.6" || { echo "=== VM_TEST_FAIL: 200.x wildcard match failed ==="; poweroff -f; }
ipv8ctl route get 222.50.1.2-172.16.1.1 | grep -q "via4:      127.0.0.7" || { echo "=== VM_TEST_FAIL: 222.x wildcard match failed ==="; poweroff -f; }

ipv8ctl route del '222.50.*.*-172.16.0.0/16' || { echo "=== VM_TEST_FAIL: 222.x wildcard del ==="; poweroff -f; }
ipv8ctl route del '200.5.*.*-198.51.100.0/24' || { echo "=== VM_TEST_FAIL: 200.x wildcard del ==="; poweroff -f; }
ipv8ctl route del 127.10.60.10-10.20.30.0/24 || { echo "=== VM_TEST_FAIL: 127.x exact del ==="; poweroff -f; }
ipv8ctl route del '127.10.*.*-10.20.0.0/16' || { echo "=== VM_TEST_FAIL: 127.x wildcard del ==="; poweroff -f; }
ipv8ctl route del 201.0.251.244-100.64.0.0/30 || { echo "=== VM_TEST_FAIL: route-connect del ==="; poweroff -f; }
ipv8ctl route del 222.1.2.3-10.1.0.0/16 || { echo "=== VM_TEST_FAIL: scoped del ==="; poweroff -f; }
ipv8ctl route del 0-0.0.0.0/0 || { echo "=== VM_TEST_FAIL: master default del ==="; poweroff -f; }

echo "=== Enabling net.ipv8.ip_forward=1 ==="
sysctl -w net.ipv8.ip_forward=1 || { echo "=== VM_TEST_FAIL: sysctl ip_forward=1 ==="; poweroff -f; }

echo "=== Injecting live IPv8 packets ==="
test_vm_packets || { echo "=== VM_TEST_FAIL: packets ==="; poweroff -f; }
sleep 1

echo "=== Adding local IPv8 address for ICMPv8 echo ==="
ipv8ctl addr add 64512-10.0.0.1/32 dev ipv80 || { echo "=== VM_TEST_FAIL: icmp addr add ==="; poweroff -f; }
ADDRS="$(ipv8ctl addr list)"
echo "$ADDRS"
echo "$ADDRS" | grep -q "64512-10.0.0.1/32 dev" || { echo "=== VM_TEST_FAIL: icmp addr list ==="; poweroff -f; }

echo "=== Injecting ICMPv8 echo + ttl=1 packets ==="
test_vm_packets || { echo "=== VM_TEST_FAIL: icmp packets ==="; poweroff -f; }
sleep 1

ipv8ctl addr del 64512-10.0.0.1/32 dev ipv80 || { echo "=== VM_TEST_FAIL: icmp addr del ==="; poweroff -f; }

echo "=== Managing the IPv8 neighbor cache ==="
ipv8ctl neigh add 64512-10.0.0.1 lladdr 02:11:22:33:44:55 dev ipv80 || { echo "=== VM_TEST_FAIL: neigh add ==="; poweroff -f; }

NEIGH="$(ipv8ctl neigh get 64512-10.0.0.1 dev ipv80)"
echo "$NEIGH"
echo "$NEIGH" | grep -q "02:11:22:33:44:55" || { echo "=== VM_TEST_FAIL: neigh get lladdr ==="; poweroff -f; }

NEIGH="$(ipv8ctl neigh list)"
echo "$NEIGH"
echo "$NEIGH" | grep -q "64512-10.0.0.1 lladdr 02:11:22:33:44:55" || { echo "=== VM_TEST_FAIL: neigh list ==="; poweroff -f; }

ipv8ctl neigh del 64512-10.0.0.1 dev ipv80 || { echo "=== VM_TEST_FAIL: neigh del ==="; poweroff -f; }
NEIGH="$(ipv8ctl neigh list)"
echo "$NEIGH"
if echo "$NEIGH" | grep -q "02:11:22:33:44:55"; then
  echo "=== VM_TEST_FAIL: neigh still present after del ==="
  poweroff -f
fi

echo "=== Managing local IPv8 interface addresses ==="
ipv8ctl addr add 64512-10.0.0.1/24 dev ipv80 || { echo "=== VM_TEST_FAIL: addr add ==="; poweroff -f; }
ADDRS="$(ipv8ctl addr list)"
echo "$ADDRS"
echo "$ADDRS" | grep -q "64512-10.0.0.1/24 dev" || { echo "=== VM_TEST_FAIL: addr list missing locator ==="; poweroff -f; }

ipv8ctl addr del 64512-10.0.0.1/24 dev ipv80 || { echo "=== VM_TEST_FAIL: addr del ==="; poweroff -f; }
ADDRS="$(ipv8ctl addr list)"
echo "$ADDRS"
if echo "$ADDRS" | grep -q "64512-10.0.0.1/24"; then
  echo "=== VM_TEST_FAIL: addr still present after del ==="
  poweroff -f
fi

echo "=== Reading kernel stats via Generic Netlink ==="
STATS="$(ipv8ctl stats)"
echo "$STATS"

get_stat() {
  echo "$STATS" | awk -v k="$1:" '$1 == k { print $2 }'
}

RX="$(get_stat rx_packets)"
V4="$(get_stat rx_v4_compat)"
FWD="$(get_stat fwd_packets)"
RTUN="$(get_stat rx_tun_pkts)"
TTUN="$(get_stat tx_tun_pkts)"
TX="$(get_stat tx_packets)"

echo "=== Removing routes & unloading ipv8.ko ==="
ipv8ctl route del 64513-10.0.0.0/24 || { echo "=== VM_TEST_FAIL: vrf route del ==="; poweroff -f; }
ipv8ctl route del 64512-10.0.0.0/24 || { echo "=== VM_TEST_FAIL: route del ==="; poweroff -f; }
rmmod ipv8 || { echo "=== VM_TEST_FAIL: rmmod ==="; poweroff -f; }

echo "=== Reload/unload stress check (clean teardown & re-init) ==="
insmod /ipv8.ko || { echo "=== VM_TEST_FAIL: reload insmod ==="; poweroff -f; }
ipv8ctl route add '127.1.*.*-10.0.0.0/8' via4 127.0.0.1 mode native || { echo "=== VM_TEST_FAIL: reload route add ==="; poweroff -f; }
ipv8ctl addr add 127.1.0.1-10.0.0.1/24 dev ipv80 || { echo "=== VM_TEST_FAIL: reload addr add ==="; poweroff -f; }
rmmod ipv8 || { echo "=== VM_TEST_FAIL: reload rmmod ==="; poweroff -f; }

echo "=== Kernel dmesg (ipv8) ==="
dmesg | grep -E "ipv8|BUG:|WARNING:|Call Trace|Oops|KASAN|lockdep|possible circular" || true

KMEMLEAK_OUT=""
if [ -r /sys/kernel/debug/kmemleak ]; then
  echo scan > /sys/kernel/debug/kmemleak
  KMEMLEAK_OUT="$(grep -E "ipv8|unreferenced object" /sys/kernel/debug/kmemleak || true)"
  if [ -n "$KMEMLEAK_OUT" ]; then
    echo "=== KMEMLEAK ==="
    cat /sys/kernel/debug/kmemleak
  fi
fi

if dmesg | grep -qE "BUG:|WARNING:|Call Trace|Oops|KASAN:|possible circular|inconsistent lock state"; then
  echo "=== VM_TEST_FAIL: kernel warning/oops in dmesg ==="
elif [ -n "$KMEMLEAK_OUT" ]; then
  echo "=== VM_TEST_FAIL: kmemleak detected ==="
elif [ "${RX:-0}" -ge 4 ] && [ "${V4:-0}" -ge 1 ] && [ "${FWD:-0}" -ge 1 ] && [ "${RTUN:-0}" -ge 3 ] && [ "${TTUN:-0}" -ge 2 ] && [ "${TX:-0}" -ge 1 ]; then
  echo "=== VM_TEST_PASS ==="
else
  echo "=== VM_TEST_FAIL: stats rx=$RX v4=$V4 fwd=$FWD rtun=$RTUN ttun=$TTUN tx=$TX ==="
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
timeout 30 qemu-system-x86_64 \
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

grep -q "=== VM_TEST_PASS ===" "$LOG"
