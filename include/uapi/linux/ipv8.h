/* SPDX-License-Identifier: GPL-2.0 WITH Linux-syscall-note */
/*
 * IPv8 - 64-bit addressing for Linux (draft-thain-ipv8-04)
 *
 * An IPv8 address is a 64-bit value split into a 32-bit Route Number (RN)
 * which is always matched exactly, and a 32-bit Local Address (LA) which is
 * an IPv4 address and may be matched with a prefix length.
 */
#ifndef _UAPI_LINUX_IPV8_H
#define _UAPI_LINUX_IPV8_H

#include <linux/types.h>

#ifndef __KERNEL__
#include <stddef.h>
#else
#include <linux/stddef.h>
#endif

/*
 * Self-contained byte-order helpers so this header works both in-kernel and
 * in userspace without pulling in linux/byteorder.h.
 */
#ifndef __ipv8_swab32
#if defined(__BYTE_ORDER__) && defined(__ORDER_BIG_ENDIAN__) && \
    __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
#define __ipv8_swap32(x)	(__u32)(x)
#else
#define __ipv8_swap32(x)	__builtin_bswap32((x))
#endif
#define ipv8_be32_to_cpu(x)	__ipv8_swap32(x)
#define ipv8_cpu_to_be32(x)	__ipv8_swap32(x)
#endif

/* Protocol constants */
#define ETH_P_IPV8		0x88B5
/*
 * Experimental protocol number for 8-over-4 transport. 253 is used here
 * pending an official IANA assignment (draft-thain-ipv8-04 section 7.3 / 11.11).
 */
#define IPPROTO_IPV8		253
#define IPV8_VERSION		8
#define IPV8_SHIM_LEN		12
#define IPV8_MIN_IP4_LEN	20
#define IPV8_MIN_HDR_LEN	(IPV8_SHIM_LEN + IPV8_MIN_IP4_LEN)
/*
 * Socket family number for AF_INET8.
 *
 * Stock Linux 7.3.8 has AF_MAX == 46, so sock_register(46) would fail with
 * -ENOBUFS.  Slot 19 was AF_ECONET, which was retired from the tree long ago
 * and is unused in 7.3.8, so we reuse it.  This keeps the module loadable
 * out-of-tree on Linux <= 7.3 without patching AF_MAX.
 */
#define AF_INET8		19
#define IPV8_ADDR_LEN		8

/* Forwarding modes */
#define IPV8_FWD_NATIVE		0
#define IPV8_FWD_VRF		1

/* Generic Netlink family name and version */
#define IPV8_GENL_NAME		"ipv8"
#define IPV8_GENL_VERSION	1
#define IPV8_MCGRP_EVENTS	"events"

/* Generic Netlink commands */
enum {
	IPV8_CMD_UNSPEC,
	IPV8_CMD_NEIGH_ADD,
	IPV8_CMD_NEIGH_DEL,
	IPV8_CMD_NEIGH_GET,
	IPV8_CMD_ROUTE_ADD,
	IPV8_CMD_ROUTE_DEL,
	IPV8_CMD_ROUTE_GET,
	IPV8_CMD_ADDR_ADD,
	IPV8_CMD_ADDR_DEL,
	IPV8_CMD_STAT_GET,
	IPV8_CMD_ROUTE_LIST,	/* dumpit: dump the whole FIB */
	IPV8_CMD_NEIGH_LIST,	/* dumpit: dump the neighbor cache */
	IPV8_CMD_ADDR_LIST,	/* dumpit: dump local interface addresses */
	IPV8_CMD_RN_MISS,	/* multicast event: RN route miss (DNS8 upcall) */
	IPV8_CMD_DEV_SET,	/* set per-interface policy flags (outside) */
	__IPV8_CMD_MAX
};

#define IPV8_CMD_MAX		(__IPV8_CMD_MAX - 1)

/* Interface policy flags (IPV8_ATTR_FLAGS in IPV8_CMD_DEV_SET) */
#define IPV8_IF_F_OUTSIDE	0x1u	/* outside/border: block 127.x/222.x */

/* Generic Netlink attributes */
enum {
	IPV8_ATTR_UNSPEC,
	IPV8_ATTR_SRC,		/* struct ipv8_addr */
	IPV8_ATTR_DST,		/* struct ipv8_addr */
	IPV8_ATTR_PREFIX,	/* be32, prefix length on LA */
	IPV8_ATTR_RN,		/* be32 route number */
	IPV8_ATTR_LA,		/* be32 local address */
	IPV8_ATTR_TTL,		/* u8 */
	IPV8_ATTR_TOS,		/* u8 */
	IPV8_ATTR_PROTOCOL,	/* u8 */
	IPV8_ATTR_FWD_MODE,	/* be32, IPV8_FWD_* */
	IPV8_ATTR_IFINDEX,	/* be32 */
	IPV8_ATTR_FLAGS,	/* be32 */
	IPV8_ATTR_TUNNEL_V4,	/* be32, outer IPv4 tunnel destination */
	IPV8_ATTR_LLADDR,	/* 6-byte L2 (MAC) address of the neighbor */
	IPV8_ATTR_GW_LA,	/* be32, next-hop gateway local address */
	IPV8_ATTR_RN_MASK,	/* be32, per-octet RN wildcard mask */
	__IPV8_ATTR_MAX
};

#define IPV8_ATTR_MAX		(__IPV8_ATTR_MAX - 1)

/* Route flags (IPV8_ATTR_FLAGS in IPV8_CMD_ROUTE_*) */
#define IPV8_ROUTE_F_ISOLATED	0x1u	/* per-RN table: no master fallback */

/*
 * IPv8 address: RN (exact match) + LA (IPv4, prefix-matchable).
 * Both fields are big-endian on the wire.
 */
struct ipv8_addr {
	__be32	rn;
	__be32	la;
};

/*
 * Socket address for AF_INET8 SOCK_DGRAM sockets.  16 bytes, all multi-byte
 * fields in network byte order.  A zero rn/la means "any" when binding and
 * "unspecified" when connecting.
 */
struct sockaddr_in8 {
	__u16		sin8_family;	/* AF_INET8 */
	__be16		sin8_port;	/* port in network byte order */
	__be32		sin8_rn;	/* 32-bit route number */
	__be32		sin8_la;	/* 32-bit local address */
	__u8		sin8_zero[4];
};

/*
 * IPv8 12-byte shim header (draft-thain-ipv8-04 section 7.1), immediately
 * followed by a standard unmodified IPv4 packet.
 */
struct ipv8_shim {
	__be32		ver_cf;		/* [31:28]=version(8), [27:24]=rsvd(0), [23:0]=cf */
	__be32		saddr_rn;	/* 32-bit source route number */
	__be32		daddr_rn;	/* 32-bit destination route number */
};

#ifndef __KERNEL__
_Static_assert(sizeof(struct ipv8_shim) == IPV8_SHIM_LEN,
	       "struct ipv8_shim must be 12 bytes");
_Static_assert(offsetof(struct ipv8_shim, ver_cf) == 0, "ver_cf offset");
_Static_assert(offsetof(struct ipv8_shim, saddr_rn) == 4, "saddr_rn offset");
_Static_assert(offsetof(struct ipv8_shim, daddr_rn) == 8, "daddr_rn offset");
#else
/*
 * In-kernel layout checks live in kernel/ipv8_main.c (BUILD_BUG_ON) so this
 * header stays free of kernel-only macros when included from userspace.
 */
#endif

/* Shim field accessors */
#define ipv8_shim_ver(s)	((__u8)(ipv8_be32_to_cpu((s)->ver_cf) >> 28))
#define ipv8_shim_rsvd(s)	((__u8)((ipv8_be32_to_cpu((s)->ver_cf) >> 24) & 0x0f))
#define ipv8_shim_cf(s)		((__u32)(ipv8_be32_to_cpu((s)->ver_cf) & 0x00ffffffu))
#define ipv8_shim_mk_ver_cf(ver, cf) \
	ipv8_cpu_to_be32((((__u32)(ver) & 0x0fu) << 28) | ((__u32)(cf) & 0x00ffffffu))

/* Reserved RN leading octets (draft-thain-ipv8-04 section 4.2 / 11) */
#define IPV8_RN_PRIVATE_INTERNAL	127u	/* 127.r.r.r: Private route space */
#define IPV8_RN_RINE_PEERING		200u	/* 200.r.r.r: RINE peering */
#define IPV8_RN_ROUTE_CONNECT		201u	/* 201.r.r.r: Route Connect space */
#define IPV8_RN_SCOPED			222u	/* 222.r.r.r: Scoped route space */
#define IPV8_RN_EXPERIMENTAL		223u	/* 223.r.r.r: Experimental */
#define IPV8_RN_SYSTEM_MASK		224u	/* 224.r.r.r: Internal masking (drop) */
#define IPV8_RN_SYSTEM			255u	/* 255.r.r.r: System / broadcast RN */

/* True when the RN leading octet is one of the reserved values. */
static inline int ipv8_rn_reserved(__be32 rn)
{
	__u8 oct = (__u8)(ipv8_be32_to_cpu(rn) >> 24);

	return oct == IPV8_RN_PRIVATE_INTERNAL ||
	       oct == IPV8_RN_RINE_PEERING ||
	       oct == IPV8_RN_ROUTE_CONNECT ||
	       oct == IPV8_RN_SCOPED ||
	       oct == IPV8_RN_EXPERIMENTAL ||
	       oct == IPV8_RN_SYSTEM_MASK ||
	       oct == IPV8_RN_SYSTEM;
}

/* True when the RN leading octet is zero (decimal rendering form). */
static inline int ipv8_rn_is_decimal(__be32 rn)
{
	return (ipv8_be32_to_cpu(rn) >> 24) == 0;
}

#endif /* _UAPI_LINUX_IPV8_H */
