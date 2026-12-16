# ipv8 — Linux Kernel Module (`ipv8.ko`) for `draft-thain-ipv8-03`

> **Prototype notice / Заметка о прототипе**
>
> **EN:** This repository is a **working prototype**. It exists to demonstrate
> integrating IPv8 (`draft-thain-ipv8-03`) into the Linux kernel and to support
> the development of the IPv8 standard. It is research/prototype code, not a
> production-ready network stack, and it is not affiliated with or endorsed by
> the IETF or the Linux kernel maintainers.
>
> **RU:** Этот репозиторий — **рабочий прототип**. Он создан для того, чтобы
> показать интеграцию IPv8 (`draft-thain-ipv8-03`) в ядро Linux и поддержать
> разработку стандарта IPv8. Это исследовательский прототип, а не
> промышленно готовый сетевой стек; проект не связан с IETF и не
> поддерживается мейнтейнерами ядра Linux.

Out-of-tree Linux kernel module implementing Internet Protocol Version 8 (IPv8) per [`docs/draft-thain-ipv8-03.txt`](docs/draft-thain-ipv8-03.txt).

## Key Protocol Parameters (`draft-thain-ipv8-03`)
- **Address size:** 64-bit (`32-bit Route Number (RN) + 32-bit Local Address (LA)`), rendered as `<RN>-<LA>`
- **IP Version:** `8`, **Minimum IHL:** `7` (28-byte base header without options)
- **Native EtherType:** `0x8080` (`ETH_P_IPV8`)
- **IPv4-Compatible EtherType:** `0x0800` (`ETH_P_IP`) when destination is at segment's Primary RN
- **Linux Socket Family:** `AF_INET8` — the draft's reference value is `46` (§7.3); this prototype reuses the retired `19` slot because stock Linux has `AF_MAX == 46` (see `include/uapi/linux/ipv8.h`)
- **Forwarding Modes:** `native` (bare RN forwarding table) and `vrf` (bound to the `vrf8-<hex RN>` VRF device)
- **VRF Device Naming:** VRF lookups use the fixed-width `vrf8-%08x` name (14 bytes, unique for every 32-bit RN). The decimal `ipv8-asn-<RN>` form is still honoured as a fallback for RN ≤ 999999, but note that `IFNAMSIZ` (16 bytes incl. NUL) truncates `ipv8-asn-1000000` to `ipv8-asn-100000`, which would collide with RN 100000 — hence the hex form is preferred

## Implemented Modules
- `include/uapi/linux/ipv8.h` — Shared UAPI header (`struct ipv8_addr`, `struct ipv8hdr`, `ETH_P_IPV8`, Generic Netlink attributes/commands, locator helpers)
- `kernel/` — Linux kernel module `ipv8.ko`:
  - `ipv8_main.c` — Module init/exit, `dev_add_pack(&ipv8_packet_type)` for `ETH_P_IPV8` (`0x8080`), RX path, IPv4-compatible fallback, VRF forwarding
  - `ipv8_fib.c` — Per-RN routing table (`native` and `vrf` forwarding modes, longest-prefix match `/0..64`), RCU-safe lookup
  - `ipv8_neigh.c` — Neighbor cache (RN/LA → link address, permanent and dynamic entries)
  - `ipv8_addr.c` — Per-interface IPv8 address management (Primary/Secondary RN, LA)
  - `ipv8_icmp.c` — ICMPv8 echo request/reply and destination-unreachable generation
  - `ipv8_dev.c` — Virtual `net_device` (`ipv80`) for TX/RX, per-CPU statistics, `ip link` integration, shared L2 forwarding helper `ipv8_dev_xmit_oif()` (neighbor-cache link-layer stamping)
  - `ipv8_tunnel.c` — 8-in-4 tunneling (IPv8 encapsulated in IPv4) and decapsulation (outer IPv4 source must match a configured tunnel peer)
  - `ipv8_sock.c` — `AF_INET8` `SOCK_DGRAM` socket family (`bind`/`connect`/`sendmsg`/`recvmsg`/`getname`); `bind()` enforces `CAP_NET_BIND_SERVICE` for ports < 1024 and `CAP_NET_ADMIN` for locators not configured on the host
  - `ipv8_netlink.c` — Generic Netlink family (`ipv8`) for configuring RN tables, routes, addresses, and interface Primary RN
  - `ipv8_compat.h` — Kernel version compatibility layer (see below)
  - `Kbuild` — Out-of-tree Kbuild
- `tools/ipv8_core.c` / `tools/ipv8_core.h` — Userspace reference codec (locator parsing/formatting, header checksums, FIB longest-prefix match) shared by the tests and the CLI
- `tools/ipv8ctl.c` — Userspace CLI tool (`ipv8ctl`) for locator parsing/formatting (`<RN>-<LA>`) and route/RN management over Generic Netlink
- `tests/` — Userspace unit tests (`test_ipv8_core.c`), in-VM packet tests (`test_vm_packets.c`), in-VM end-to-end echo test (`test_vm_e2e.c`), and the QEMU harnesses (`run_vm_test.sh`, `run_vm_e2e.sh`)

## Kernel Compatibility
The module builds against **Linux 5.15 through 7.x**. Version differences are
isolated in `kernel/ipv8_compat.h`:

| Helper | Behaviour |
| --- | --- |
| `ipv8_sockaddr_t` | `struct sockaddr_unsized` on `>= 6.19`, `struct sockaddr` on older kernels (used by `ipv8_bind()`/`ipv8_connect()`) |
| `ipv8_netif_rx()` | `netif_rx()` on `>= 5.18`, `netif_rx_ni()` on older kernels |
| `ipv8_dev_init_tstats()` / `ipv8_dev_free_tstats()` | `dev->pcpu_stat_type = NETDEV_PCPU_STAT_TSTATS` on `>= 6.9`; explicit `netdev_alloc_pcpu_stats()` / `free_percpu()` on older kernels (wired via `ndo_init`/`ndo_uninit`) |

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
