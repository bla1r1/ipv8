# ipv8 — Linux Kernel Module (`ipv8.ko`) for `draft-thain-ipv8-04`

> **Reference Implementation Notice**
>
> Out-of-tree Linux kernel module (`ipv8.ko`) implementing the IPv8 (`draft-thain-ipv8-04`)
> network stack: 12-byte shim + unmodified IPv4, `ETH_P_IPV8` (`0x88B5`), `8-over-4`
> (`IPPROTO_IPV8 = 253`), `AF_INET8` (`SOCK_DGRAM`, `SOCK_STREAM`, `SOCK_RAW`), dynamic
> `ARP8` with confirmed IPv4-only fallback, `ICMPv8`/PMTUD, fragmentation/reassembly,
> Netfilter hooks, and per-RN FIB isolation. Verified in QEMU/KVM across Linux `6.12.6`
> (`KASAN` + `lockdep` + `kmemleak`) and `7.3.8`.

## Quick Overview
- **Zero-NAT overlapping IPv4:** Two clients behind the same IPv8 edge (`64512-10.0.0.1` and `64514-10.0.0.1`) share the identical RFC 1918 Local Address `10.0.0.1` and communicate end-to-end with `64513-10.0.0.2` over an IPv4-only transit core (`8-over-4`) without NAT, preserving full 64-bit IPv8 identities.
- **Full L4 over `AF_INET8`:** `SOCK_DGRAM` (UDP), `SOCK_RAW`, and `SOCK_STREAM` (TCP with 3-way handshake, sliding window, out-of-order `ofo_queue`, 3-dup-ACK fast retransmit, `FIONREAD`, `TCP_NODELAY`/`TCP_MAXSEG`/`TCP_INFO`/`SO_REUSEADDR`, and PMTU updates from `ICMP_FRAG_NEEDED`).
- **Coexistence & Security:** Dynamic `ARP8` (`255.255.255.255` gateway resolution) with fallback to bare `ETH_P_IP` only for confirmed IPv4-only neighbors, `222.x`/`201.x` per-RN table isolation, `outside` border egress filtering (`127.x`/`222.x` blocked), and `IPV8_CMD_RN_MISS` Generic Netlink events (`ipv8ctl monitor`).

Out-of-tree Linux kernel module implementing Internet Protocol Version 8 (IPv8) per [`docs/draft-thain-ipv8-04.txt`](docs/draft-thain-ipv8-04.txt).

## Key Protocol Parameters (`draft-thain-ipv8-04`)
- **Address size:** 64-bit (`32-bit Route Number (RN) + 32-bit Local Address (LA)`), rendered canonically as `<RN>-<LA>` (legacy 8-octet dotted `R.R.R.R.n.n.n.n` accepted on input)
- **Wire format:** 12-byte `ipv8_shim` (`Version (4b)=8 | Rsvd (4b) | CF (24b)`, `saddr_rn`, `daddr_rn`) prepended to an unmodified IPv4 packet (`IPV8_MIN_HDR_LEN = 32` bytes)
- **Native EtherType:** `0x88B5` (`ETH_P_IPV8`, IEEE 802 Local Experimental Ethertype 1 pending IEEE assignment)
- **8-over-4 Transport:** `IPPROTO_IPV8 = 253` (outer IPv4 carrying `shim + inner IPv4`, +32 bytes overhead)
- **IPv4-Compatible Form:** shim with `daddr_rn == 0` (stripped and delivered to the main IPv4 stack)
- **Linux Socket Family:** `AF_INET8` (`SOCK_DGRAM`, `SOCK_STREAM`, `SOCK_RAW`) — the draft's reference value is `46` (§7.6); this out-of-tree module reuses retired slot `19` because stock Linux has `AF_MAX == 46` (see `include/uapi/linux/ipv8.h`)
- **Route Spaces & Forwarding Modes (§4.2, §7.7):**
  - `224.x` / `255.x` system space dropped on receipt and rejected at route-add time (`255.255.255.255` used as ARP8 broadcast/any-RN target)
  - `222.x` (Scoped) and `201.x` (Route Connect) automatically placed in isolated per-RN tables with no leakage into the master default route (`0-0.0.0.0/0`); explicit `isolated` flag supported for other RNs
  - Per-octet wildcard RN matching (`*`) for Private (`127.x`), Scoped (`222.x`), and RINE (`200.x`)
  - `native` and `vrf` (Provider Edge, `ipv8-%04x-%04x` / `vrf8-%08x` / `ipv8-asn-<RN>`) forwarding modes
  - Per-netns `sysctl net.ipv8.ip_forward` (default `0`, host mode)
- **Default Interface MTU:** `9000` on `ipv80` (§7.5)

## Implemented Modules
- `include/uapi/linux/ipv8.h` — Shared UAPI header (`struct ipv8_addr`, `struct ipv8_shim`, `struct sockaddr_in8`, `ETH_P_IPV8`, Generic Netlink commands/attributes/events, RN space helpers)
- `kernel/` — Linux kernel module `ipv8.ko`:
  - `ipv8_main.c` — Module init/exit, `ETH_P_IPV8` (`0x88B5`) RX path, `224.x`/`255.x` drop, `daddr_rn == 0` IPv4-compatible fallback, `net.ipv8.ip_forward` gating, VRF forwarding, inner IPv4 fragmentation (`ipv8_fragment_xmit`), and `NF_INET_FORWARD` Netfilter hook
  - `ipv8_fib.c` — Per-netns RCU-protected FIB with isolated per-RN tables (`222.x`, `201.x`, `IPV8_ROUTE_F_ISOLATED`), per-octet wildcard RN matching (`127.x`, `222.x`, `200.x`), master default fallback, and LPM on LA
  - `ipv8_neigh.c` — Per-netns RCU-protected neighbor cache (`(rn, la, oif) -> lladdr`, permanent, dynamic, and `IPV8_NEIGH_FLAG_V4_ONLY`)
  - `ipv8_arp.c` — Dynamic `ARP8` (`ETH_P_ARP`, `ar_pro = ETH_P_IPV8`, `ar_pln = 8`, broadcast RN `255.255.255.255` gateway resolution) and confirmed IPv4-only fallback (`ETH_P_IP` with shim removal and L4 checksum recalculation per §7.4)
  - `ipv8_addr.c` — Per-netns interface IPv8 address table
  - `ipv8_dev.c` — Per-netns virtual `net_device` (`ipv80`, `netns_immutable`), per-netns `net.ipv8.ip_forward` sysctl, `outside` border policy (`IPV8_IF_F_OUTSIDE` blocking `127.x`/`222.x` egress), `NETDEV_UNREGISTER` cleanup notifier, shared L2 TX (`ipv8_dev_xmit_oif`, `ipv8_strip_shim_v4`)
  - `ipv8_tunnel.c` — `8-over-4` encapsulation (`ipv8_iptunnel_xmit`) and decapsulation (outer IPv4 source validated against configured tunnel peers), path MTU / fragmentation handling
  - `ipv8_sock.c` — `AF_INET8` socket registration, `SOCK_DGRAM` / `SOCK_RAW`, L4 pseudo-header checksum with RN, `NF_INET_LOCAL_IN` / `NF_INET_LOCAL_OUT` Netfilter hooks
  - `ipv8_tcp.c` — `AF_INET8` `SOCK_STREAM` (TCP) state machine (`bind`, `listen`, `accept`, `connect`, `sendmsg`, `recvmsg`, `shutdown`, `poll`, `ioctl(FIONREAD)`, `getname`, `setsockopt`/`getsockopt` for `TCP_NODELAY`/`TCP_MAXSEG`/`TCP_INFO`/`SO_REUSEADDR`, sliding window, `ofo_queue`, 3-dup-ACK fast retransmit, retransmission timer, PMTU shrink, `sk_backlog_rcv`)
  - `ipv8_frag.c` — Bounded, timer-protected inner IPv4 fragment reassembly for local IPv8 delivery
  - `ipv8_icmp.c` — ICMPv8 echo request/reply and rate-limited `ICMP_DEST_UNREACH` (`ICMP_NET_UNREACH`, `ICMP_PORT_UNREACH`, `ICMP_FRAG_NEEDED` with 12 B / 32 B overhead) and `ICMP_TIME_EXCEEDED`
  - `ipv8_netlink.c` — Generic Netlink family (`ipv8`) for routes, neighbors, addresses, stats, and rate-limited `IPV8_CMD_RN_MISS` multicast notifications on the `events` group
  - `ipv8_compat.h` — Kernel version compatibility layer (`Linux 5.15 – 7.x`)
  - `Kbuild` — Out-of-tree Kbuild
- `tools/ipv8_core.c` / `tools/ipv8_core.h` — Userspace reference codec (canonical `<RN>-<LA>`, wildcard RN routes, legacy 8-octet dotted input, IPv4/shim validation, RN space classification)
- `tools/ipv8ctl.c` — Userspace CLI tool (`ipv8ctl`) for locator parsing and route/neighbor/address/stats management over Generic Netlink
- `userspace/` — Userspace control-plane daemons integrating with `ipv8.ko`:
  - `nl8.c` / `nl8.h` — Generic Netlink client helper (`ipv8` family, `events` multicast subscription, `IPV8_CMD_RN_MISS` receiver, route/border programming)
  - `dns8d.c` / `dns8_core.{c,h}` — DNS8 Handle Resolver daemon (§8.2): UDP DNS `A` server returning real LAs for own-RN and RN 0, sticky `198.18.0.0/15` handles for cross-RN names, and `REFUSED` for unauthorized scoped `222.x` RNs
  - `xlate8d.c` / `xlate8_core.{c,h}` — XLATE8 border, RN-miss upcall & packet translation daemon (§7.4, §8.2): subscribes to `IPV8_CMD_RN_MISS`, installs resolved routes into `ipv8.ko`, manages `outside` border flags, and performs live `4-to-8` / `8-to-4` packet rewriting (`--bridge`) with IPv4 + 20-byte IPv8 L4 checksum recomputation
  - `bgp8d.c` / `bgp8_core.{c,h}` — BGP8/BGP8x route control daemon (§8.6): exchanges `<RN>-<LA>` reachability over TCP (compact or `--rfc4271` binary `OPEN`/`UPDATE`/`KEEPALIVE` with MP-BGP, RFC 8092 `LARGE_COMMUNITIES`, and BGP8x Cost Factor) and installs best paths into `ipv8.ko`
  - `dhcp8d.c` / `dhcp8_core.{c,h}` — DHCP8 lease & Route Number assignment daemon: serves RFC 2131 leases carrying LA, gateway, DNS8, and Option 224 (`RN`)
- `tests/` — Userspace unit tests (`test_ipv8_core.c` 133 checks, `test_userspace.c` 61 checks), in-VM packet & socket tests (`test_vm_packets.c`), in-VM E2E suite (`test_vm_e2e.c`), and QEMU/KVM harnesses (`run_vm_test.sh`, `run_vm_e2e.sh`)

## Kernel Compatibility
The module builds and passes tests across **Linux 5.15 through 7.x** (verified in QEMU/KVM on both **Linux 6.12.6** with `KASAN`/`lockdep`/`kmemleak` and **Linux 7.3.8**). Version differences are isolated in `kernel/ipv8_compat.h`:

| Helper | Behaviour |
| --- | --- |
| `ipv8_sockaddr_t` | `struct sockaddr_unsized` on `>= 6.19`, `struct sockaddr` on older kernels |
| `ipv8_register_net_sysctl()` | `register_net_sysctl_sz()` on `>= 6.6`, `register_net_sysctl()` on older kernels |
| `ipv8_timer_delete_sync()` / `ipv8_from_timer()` | `timer_delete_sync()` (`>= 6.2`) / `timer_container_of()` (`>= 6.16`), legacy names on older kernels |
| `IPV8_DEFINE_ACCEPT` / `ipv8_accept_flags()` | `struct proto_accept_arg *` on `>= 6.10`, `(int flags, bool kern)` on older kernels |
| `ipv8_netif_rx()` | `netif_rx()` on `>= 5.18`, `netif_rx_ni()` on older kernels |
| `ipv8_dev_init_tstats()` / `ipv8_dev_free_tstats()` | `dev->pcpu_stat_type = NETDEV_PCPU_STAT_TSTATS` on `>= 6.9`; explicit `netdev_alloc_pcpu_stats()` / `free_percpu()` on older kernels |
| `ipv8_iptunnel_xmit()` | 11-arg `iptunnel_xmit(..., ipcb_flags)` on `>= 6.13`; 10-arg on older kernels |
| `ipv8_dev_set_netns_immutable()` | `dev->netns_immutable = true` (`>= 6.13`), `dev->netns_local = true` (`6.12`), `NETIF_F_NETNS_LOCAL` (`< 6.12`) |

## License
- **GPL-2.0** — see [`LICENSE`](LICENSE). Every source file carries an `SPDX-License-Identifier: GPL-2.0` tag, and `kernel/ipv8_main.c` declares `MODULE_LICENSE("GPL")`.
- The UAPI header `include/uapi/linux/ipv8.h` is tagged `GPL-2.0 WITH Linux-syscall-note`.

## Building and Testing
```bash
# Userspace unit tests + ipv8ctl CLI (no kernel headers required)
make test

# Kernel module (requires linux-headers for the running kernel, built with W=1)
make module

# Boot a QEMU/KVM VM, insmod ipv8.ko, run FIB/wildcard/sysctl/packet/reload tests, check dmesg/kmemleak
make vm-test

# Boot a QEMU/KVM VM, run the full multi-netns E2E suite:
#   - 8-over-4 tunnel UDP + TCP
#   - native ETH_P_IPV8 over veth (UDP + TCP)
#   - dynamic ARP8 resolution
#   - inner IPv4 fragmentation + reassembly (MTU 500)
#   - PMTUD DF=1 (ICMP_FRAG_NEEDED with 12B shim deduction)
#   - confirmed IPv4-only neighbor fallback (§7.4)
#   - 6-node no-NAT topology (2 overlapping-LA clients <-> ipv8R1 <-> coreV4 <-> ipv8R2 <-> clientB, UDP + 64KB TCP stream + border outside guard)
#   - Userspace daemons E2E (bgp8d compact + --rfc4271, xlate8d IPV8_CMD_RN_MISS upcall, dns8d UDP handles, live 4-to-8/8-to-4 xlate8d bridge)
make vm-e2e

# Custom / debug kernel (e.g. KASAN + lockdep + kmemleak):
VM_KERNEL=/path/to/bzImage VM_VETH_KO=/path/to/veth.ko make KDIR=/path/to/kbuild vm-test vm-e2e

# Cleanup
make clean          # userspace build artifacts
make module-clean   # kernel build artifacts
```

The VM targets never touch the host kernel: `insmod`/`rmmod` only run inside the throwaway QEMU guest.

## Scope Notes
- This repository covers the full **Linux kernel dataplane** (`ipv8.ko`: L4 `AF_INET8` sockets, `ARP8`, `ICMPv8`/PMTUD, fragmentation/reassembly, Netfilter hooks, Generic Netlink) and **userspace control/translation daemons** (`ipv8ctl`, `dns8d`, `xlate8d`, `bgp8d`, `dhcp8d`).
- Production multi-vendor router integrations (e.g., FRR/BIRD plugins for `OSPF8`/`IS-IS8` interior flooding) are outside this standalone reference repository.
