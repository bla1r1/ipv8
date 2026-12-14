# ipv8 — Linux Kernel Module (`ipv8.ko`) for `draft-thain-ipv8-03`

Out-of-tree Linux kernel module implementing Internet Protocol Version 8 (IPv8) per [`docs/draft-thain-ipv8-03.txt`](docs/draft-thain-ipv8-03.txt).

## Key Protocol Parameters (`draft-thain-ipv8-03`)
- **Address size:** 64-bit (`32-bit Route Number (RN) + 32-bit Local Address (LA)`), rendered as `<RN>-<LA>`
- **IP Version:** `8`, **Minimum IHL:** `7` (28-byte base header without options)
- **Native EtherType:** `0x8080` (`ETH_P_IPV8`)
- **IPv4-Compatible EtherType:** `0x0800` (`ETH_P_IP`) when destination is at segment's Primary RN
- **Linux Socket Family:** `AF_INET8 = 46` (reference value from §7.3)
- **Forwarding Modes:** `native` (bare RN forwarding table) and `vrf` (bound to `ipv8-asn-<RN>` VRF)

## Planned Layout
- `include/uapi/linux/ipv8.h` — Shared UAPI header (`struct ipv8_addr`, `struct ipv8hdr`, `ETH_P_IPV8`, Generic Netlink attributes/commands, locator helpers)
- `kernel/` — Linux kernel module `ipv8.ko`:
  - `ipv8_main.c` — Module init/exit, `dev_add_pack(&ipv8_packet_type)` for `ETH_P_IPV8` (`0x8080`), per-netns state
  - `ipv8_hdr.c` — IPv8 header validation (Version=8, IHL>=7, RFC 1071 checksum), IPv4-compatible fast-path (`src_rn == 0 && dst_rn == 0`), encapsulation/decapsulation
  - `ipv8_fib.c` — Per-RN routing table (`native` and `vrf` forwarding modes, longest-prefix match `/0..64`)
  - `ipv8_dev.c` — Virtual `net_device` (`ipv80`) for TX/RX and `ip link` integration
  - `ipv8_netlink.c` — Generic Netlink family (`ipv8`) for configuring RN tables, routes, and interface Primary RN
  - `Kbuild` / `Makefile` — Out-of-tree Kbuild
- `tools/ipv8ctl.c` — Userspace CLI tool (`ipv8ctl`) for locator parsing/formatting (`<RN>-<LA>`), route/RN management over Generic Netlink
- `tests/` — Userspace unit tests for header parsing/checksums, `<RN>-<LA>` locator rendering (§3, §5.4 reserved blocks), and FIB longest-prefix match (runnable even without loading the kernel module)

## Building
```bash
# Userspace tests & CLI (no kernel headers required)
make test

# Kernel module (requires linux-headers for running kernel)
make module
```
