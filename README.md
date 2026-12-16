# ipv8 — Linux Kernel Module (`ipv8.ko`) for `draft-thain-ipv8-04`

> **Prototype notice / Заметка о прототипе**
>
> **EN:** This repository is a **working prototype**. It exists to demonstrate
> integrating IPv8 (`draft-thain-ipv8-04`) into the Linux kernel and to support
> the development of the IPv8 standard. It is research/prototype code, not a
> production-ready network stack, and it is not affiliated with or endorsed by
> the IETF or the Linux kernel maintainers.
>
> **RU:** Этот репозиторий — **рабочий прототип**. Он создан для того, чтобы
> показать интеграцию IPv8 (`draft-thain-ipv8-04`) в ядро Linux и поддержать
> разработку стандарта IPv8. Это исследовательский прототип, а не
> промышленно готовый сетевой стек; проект не связан с IETF и не
> поддерживается мейнтейнерами ядра Linux.

Out-of-tree Linux kernel module implementing Internet Protocol Version 8 (IPv8) per [`docs/draft-thain-ipv8-04.txt`](docs/draft-thain-ipv8-04.txt).

## Key Protocol Parameters (`draft-thain-ipv8-04`)
- **Address size:** 64-bit (`32-bit Route Number (RN) + 32-bit Local Address (LA)`), rendered as `<RN>-<LA>`
- **Wire format:** 12-byte `ipv8_shim` (`Version (4b)=8 | Rsvd (4b) | CF (24b)`, `saddr_rn`, `daddr_rn`) prepended to an unmodified IPv4 packet (`IPV8_MIN_HDR_LEN = 32` bytes)
- **Native EtherType:** `0x88B5` (`ETH_P_IPV8`, IEEE 802 Local Experimental Ethertype 1 pending IEEE assignment)
- **8-over-4 Transport:** `IPPROTO_IPV8 = 253` (outer IPv4 carrying `shim + inner IPv4`)
- **IPv4-Compatible Form:** shim with `daddr_rn == 0` (stripped and delivered to the main IPv4 stack without recomputing IPv4/L4 checksums)
- **Linux Socket Family:** `AF_INET8` — the draft's reference value is `46` (§7.6); this prototype reuses the retired `19` slot because stock Linux has `AF_MAX == 46` (see `include/uapi/linux/ipv8.h`)
- **Forwarding Modes:** `native` and `vrf` (Provider Edge, `ipv8-xxxx-xxxx` VRF device)
- **VRF Device Naming:** VRF lookups use the fixed-width `ipv8-%04x-%04x` name (14 bytes, unique for every 32-bit RN per `-04`, falling back to `vrf8-%08x` and `ipv8-asn-<RN>` for RN ≤ 999999)
- **Default Interface MTU:** `9000` on `ipv80` (§7.5)

## Implemented Modules
- `include/uapi/linux/ipv8.h` — Shared UAPI header (`struct ipv8_addr`, `struct ipv8_shim`, `struct sockaddr_in8`, `ETH_P_IPV8`, Generic Netlink attributes/commands, RN space helpers)
- `kernel/` — Linux kernel module `ipv8.ko`:
  - `ipv8_main.c` — Module init/exit, `dev_add_pack(&ipv8_packet_type)` for `ETH_P_IPV8` (`0x88B5`), RX path (`224.x`/`255.x` drop, `daddr_rn == 0` IPv4-compatible fallback, VRF forwarding)
  - `ipv8_fib.c` — Per-netns routing table (`native` and `vrf` forwarding modes, longest-prefix match on LA with prefix masking), RCU-safe lookup
  - `ipv8_neigh.c` — Per-netns neighbor cache (RN/LA → link address, permanent and dynamic entries)
  - `ipv8_addr.c` — Per-netns interface IPv8 address management
  - `ipv8_icmp.c` — ICMPv8 echo request/reply and rate-limited destination-unreachable / TTL-exceeded generation
  - `ipv8_dev.c` — Per-netns virtual `net_device` (`ipv80`, `netns_immutable`), `NETDEV_UNREGISTER` cleanup notifier, shared L2 forwarding helper `ipv8_dev_xmit_oif()`
  - `ipv8_tunnel.c` — `8-over-4` encapsulation (`ipv8_iptunnel_xmit`) and decapsulation (outer IPv4 source must match a configured peer)
  - `ipv8_sock.c` — `AF_INET8` (`SOCK_DGRAM` / `SOCK_RAW`) socket family (`bind`/`connect`/`sendmsg`/`recvmsg`/`getname`/`poll`); `bind()` enforces `CAP_NET_BIND_SERVICE` and `CAP_NET_ADMIN`
  - `ipv8_netlink.c` — Generic Netlink family (`ipv8`) for configuring routes (`gw`, `via4`, `mode`), neighbors, addresses, and reading per-netns stats
  - `ipv8_compat.h` — Kernel version compatibility layer (see below)
  - `Kbuild` — Out-of-tree Kbuild
- `tools/ipv8_core.c` / `tools/ipv8_core.h` — Userspace reference codec (locator parsing/formatting, IPv4/shim validation, RN space classification) shared by tests and `ipv8ctl`
- `tools/ipv8ctl.c` — Userspace CLI tool (`ipv8ctl`) for locator parsing and route/neighbor/address/stats management over Generic Netlink
- `tests/` — Userspace unit tests (`test_ipv8_core.c`), in-VM packet & socket tests (`test_vm_packets.c`), in-VM end-to-end echo test (`test_vm_e2e.c`), and QEMU harnesses (`run_vm_test.sh`, `run_vm_e2e.sh`)

## Kernel Compatibility
The module builds against **Linux 5.15 through 7.x**. Version differences are
isolated in `kernel/ipv8_compat.h`:

| Helper | Behaviour |
| --- | --- |
| `ipv8_sockaddr_t` | `struct sockaddr_unsized` on `>= 6.19`, `struct sockaddr` on older kernels |
| `ipv8_netif_rx()` | `netif_rx()` on `>= 5.18`, `netif_rx_ni()` on older kernels |
| `ipv8_dev_init_tstats()` / `ipv8_dev_free_tstats()` | `dev->pcpu_stat_type = NETDEV_PCPU_STAT_TSTATS` on `>= 6.9`; explicit `netdev_alloc_pcpu_stats()` / `free_percpu()` on older kernels |
| `ipv8_iptunnel_xmit()` | 11-arg `iptunnel_xmit(..., ipcb_flags)` on `>= 6.10`; 10-arg on older kernels |
| `ipv8_dev_set_netns_immutable()` | `dev->netns_immutable = true` on `>= 6.12`; `NETIF_F_NETNS_LOCAL` on older kernels |

## License
- **GPL-2.0** — see [`LICENSE`](LICENSE). Every source file carries an
  `SPDX-License-Identifier: GPL-2.0` tag, and `kernel/ipv8_main.c` declares
  `MODULE_LICENSE("GPL")`.
- The UAPI header `include/uapi/linux/ipv8.h` is tagged
  `GPL-2.0 WITH Linux-syscall-note`, so the userspace-visible interface can be
  vendored or upstreamed cleanly.

## Building and Testing
```bash
# Userspace unit tests + ipv8ctl CLI (no kernel headers required)
make test

# Kernel module (requires linux-headers for the running kernel, built with W=1)
make module

# Boot a QEMU VM, insmod ipv8.ko, run packet-level tests, check dmesg
make vm-test

# Boot a QEMU VM, run the full end-to-end IPv8 echo test over a tunnel
make vm-e2e

# Cleanup
make clean          # userspace build artifacts
make module-clean   # kernel build artifacts
```

The VM targets never touch the host kernel: `insmod`/`rmmod` only run inside
the throwaway QEMU guest.

## Known PoC Limitations
- Native `ETH_P_IPV8` packets do not traverse Linux Netfilter `INPUT`/`FORWARD`
  hooks (only `IPv8-in-IPv4` encapsulated outer packets are visible to IPv4
  netfilter).
- Forwarding is driven directly by FIB route entries without a separate
  `ip_forward`-style sysctl toggle.
