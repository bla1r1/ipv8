# IPv8 Kernel Module Engineering Tasks

Reference specification: `docs/draft-thain-ipv8-03.txt`.

## Milestone 1: UAPI Header, Locator Codec & Packet Validation
- Create `include/uapi/linux/ipv8.h` with:
  - `ETH_P_IPV8` (`0x8080`), `IPV8_VERSION` (`8`), `IPV8_MIN_IHL` (`7`), `IPV8_MIN_HDR_LEN` (`28`), `AF_INET8` (`46`)
  - `struct ipv8_addr { __be32 rn; __be32 la; };`
  - `struct ipv8hdr` matching §7.1 bit-for-bit (endian-safe `__LITTLE_ENDIAN_BITFIELD` / `__BIG_ENDIAN_BITFIELD`)
  - Reserved RN block constants from §5.4 (`127.0.0.0/8` private internal, `100.0.0.0/8` RINE peering, `222.0.0.0/8` interior link)
  - Generic Netlink family name `"ipv8"`, version `1`, commands & attributes for RN/route/iface management
- Implement canonical `<RN>-<LA>` locator parser/formatter (§3.1–§3.3) in `tools/ipv8_addr.c` + unit tests in `tests/test_ipv8_core.c` covering:
  - Decimal RN rendering when leading octet is 0 (`64512-10.0.0.1`, `0-192.0.2.1`)
  - Dotted-quad RN rendering when leading octet is non-zero (`127.0.0.1-10.0.0.1`, `100.64.0.1-198.51.100.2`)
  - Prefix lengths `/0`..`/64`
  - IPv8 header checksum (RFC 1071) and validation (Version=8, IHL>=7, tot_len>=ihl*4)

## Milestone 2: Core Kernel Module (`ipv8.ko`)
- `kernel/ipv8_main.c`: register `packet_type` for `ETH_P_IPV8` (`0x8080`), validate incoming `sk_buff`, handle IPv4-compatible form (`src_rn == 0 && dst_rn == 0`), lookup FIB, forward or deliver locally
- `kernel/ipv8_fib.c`: RN-keyed FIB supporting `native` and `vrf` modes (§7.3) with `/0..64` longest-prefix match and RCU-safe lookup
- `kernel/ipv8_dev.c`: virtual `net_device` (`ipv80`) for TX/RX and counters
- `kernel/ipv8_netlink.c`: Generic Netlink control plane
- `kernel/Kbuild` + top-level `Makefile`

## Milestone 3: `ipv8ctl` CLI & Integration Verification
- `tools/ipv8ctl.c`: CLI talking to `ipv8` Generic Netlink family (`rn add/del/show`, `route add/del/show`, `addr parse/format`)
- Clean build of `make test` (gcc/clang) and `make module` (Kbuild)
