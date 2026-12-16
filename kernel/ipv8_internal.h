/* SPDX-License-Identifier: GPL-2.0 */
/* Internal interfaces shared by the IPv8 kernel module. */
#ifndef _IPV8_INTERNAL_H
#define _IPV8_INTERNAL_H

#include <linux/types.h>
#include <linux/list.h>
#include <linux/rcupdate.h>
#include <linux/spinlock.h>
#include <linux/atomic.h>
#include <linux/if_ether.h>
#include <linux/netdevice.h>
#include <linux/genetlink.h>
#include <linux/ip.h>
#include <net/ip.h>
#include "ipv8_compat.h"
#include <uapi/linux/ipv8.h>

#define IPV8_MAX_PREFIX_LEN	32
#define IPV8_DEV_NAME		"ipv80"
#define IPV8_DEV_NAME_LEN	IFNAMSIZ

/* Neighbor cache entry flags. */
#define IPV8_NEIGH_FLAG_PERMANENT	0x1u
#define IPV8_NEIGH_FLAG_LLADDR_SET	0x2u
#define IPV8_NEIGH_FLAG_V4_ONLY		0x4u
#define IPV8_NEIGH_FLAG_INCOMPLETE	0x8u

/* Local interface address flags. */
#define IPV8_IFADDR_FLAG_FAVORABLE	0x1u
#define IPV8_IFADDR_FLAG_DEPRECATED	0x2u
#define IPV8_IFADDR_FLAG_NOPATH		0x4u
#define IPV8_IFADDR_FLAG_ANYCAST	0x8u

/*
 * Statistics reply attributes.  Numbered above the uapi IPV8_ATTR_* range so
 * they never collide with the published attribute IDs.
 */
enum {
	IPV8_STAT_RX_PKTS	= 32,
	IPV8_STAT_RX_BYTES,
	IPV8_STAT_RX_DROPPED,
	IPV8_STAT_RX_V4_COMPAT,
	IPV8_STAT_TX_PKTS,
	IPV8_STAT_TX_BYTES,
	IPV8_STAT_FWD_PKTS,
	IPV8_STAT_RX_TUN_PKTS,
	IPV8_STAT_TX_TUN_PKTS,
};

/* Forwarding decision for a matched route. */
#define IPV8_ROUTE_FLAG_LOCAL	0x1u

struct ipv8_route {
	struct list_head list;		/* RCU-protected FIB chain */
	struct rcu_head rcu;
	const struct net *net;		/* owning network namespace */
	__be32 rn;			/* route number (wildcarded octets zeroed) */
	__be32 rn_mask;			/* per-octet mask (0xff=exact, 0x00=*) */
	__be32 la;			/* local address (IPv4 form) */
	u8 prefix_len;			/* 0..32 bits of LA matched */
	u8 fwd_mode;			/* IPV8_FWD_NATIVE | IPV8_FWD_VRF */
	u32 flags;			/* IPV8_ROUTE_F_* */
	int oif;			/* output ifindex, 0 = any */
	__be32 gw_la;			/* next-hop local address */
	__be32 tunnel_v4_dst;		/* outer IPv4 tunnel destination, 0 = none */
};

struct ipv8_neigh {
	struct list_head list;		/* RCU-protected neighbor chain */
	struct rcu_head rcu;
	const struct net *net;		/* owning network namespace */
	__be32 rn;			/* exact-match route number */
	__be32 la;			/* local address (IPv4 form) */
	int oif;			/* output ifindex, 0 = any */
	u32 flags;			/* IPV8_NEIGH_FLAG_* */
	u8 lladdr[ETH_ALEN];		/* link-layer (MAC) address */
};

/* Local interface address: (rn, la/prefix_len) owned by @ifindex. */
struct ipv8_ifaddr {
	struct list_head list;		/* RCU-protected address chain */
	struct rcu_head rcu;
	const struct net *net;		/* owning network namespace */
	__be32 rn;			/* exact-match route number */
	__be32 la;			/* local address (IPv4 form) */
	u8 prefix_len;			/* 0..32 bits of LA matched */
	int ifindex;			/* owning interface, 0 = any */
	u32 flags;			/* IPV8_IFADDR_FLAG_* */
};

struct ipv8_stats {
	atomic64_t rx_packets;
	atomic64_t rx_bytes;
	atomic64_t rx_dropped;
	atomic64_t rx_v4_compat;
	atomic64_t tx_packets;
	atomic64_t tx_bytes;
	atomic64_t fwd_packets;
	atomic64_t rx_tun_packets;
	atomic64_t tx_tun_packets;
};

extern struct ipv8_stats ipv8_stats;
extern struct genl_family ipv8_genl_family;

/* kernel/ipv8_fib.c */
int ipv8_fib_add(const struct net *net, __be32 rn, __be32 rn_mask, __be32 la,
		 u8 prefix_len, u8 fwd_mode, u32 flags, int oif,
		 __be32 gw_la, __be32 tunnel_v4_dst);
int ipv8_fib_del(const struct net *net, __be32 rn, __be32 rn_mask, __be32 la,
		 u8 prefix_len);
struct ipv8_route *ipv8_fib_lookup(const struct net *net, __be32 rn, __be32 la);
int ipv8_fib_get_at(const struct net *net, unsigned int index,
		    struct ipv8_route *out);
bool ipv8_fib_has_tunnel_peer(const struct net *net, __be32 peer_v4);
void ipv8_fib_flush_net(const struct net *net);
void ipv8_fib_flush_oif(const struct net *net, int oif);
void ipv8_fib_flush(void);
unsigned int ipv8_fib_count(const struct net *net);

/* kernel/ipv8_neigh.c */
int ipv8_neigh_init(void);
void ipv8_neigh_exit(void);
int ipv8_neigh_add(const struct net *net, __be32 rn, __be32 la, int oif,
		   u32 flags, const u8 lladdr[ETH_ALEN]);
int ipv8_neigh_del(const struct net *net, __be32 rn, __be32 la, int oif);
struct ipv8_neigh *ipv8_neigh_lookup(const struct net *net, __be32 rn,
				     __be32 la, int oif);
int ipv8_neigh_get_one(const struct net *net, __be32 rn, __be32 la, int oif,
		       struct ipv8_neigh *out);
int ipv8_neigh_get_at(const struct net *net, unsigned int index,
		      struct ipv8_neigh *out);
void ipv8_neigh_flush_net(const struct net *net);
void ipv8_neigh_flush_oif(const struct net *net, int oif);
void ipv8_neigh_flush(void);
unsigned int ipv8_neigh_count(const struct net *net);

/* kernel/ipv8_arp.c */
int ipv8_arp_init(void);
void ipv8_arp_exit(void);
int ipv8_arp_resolve_xmit(struct net *net, struct net_device *out,
			  struct sk_buff *skb, __be32 daddr_rn,
			  __be32 daddr_la);
void ipv8_arp_flush_net(const struct net *net);
void ipv8_arp_flush_oif(const struct net *net, int oif);

/* kernel/ipv8_addr.c */
int ipv8_addr_init(void);
void ipv8_addr_exit(void);
int ipv8_addr_add(const struct net *net, __be32 rn, __be32 la, u8 prefix_len,
		  int ifindex, u32 flags);
int ipv8_addr_del(const struct net *net, __be32 rn, __be32 la, u8 prefix_len,
		  int ifindex);
bool ipv8_addr_is_local(const struct net *net, __be32 rn, __be32 la,
			int ifindex);
bool ipv8_addr_pick_src(const struct net *net, __be32 *rn_out, __be32 *la_out,
			int ifindex);
bool ipv8_addr_find_by_la(const struct net *net, __be32 la, int ifindex,
			  __be32 *rn_out);
int ipv8_addr_get_at(const struct net *net, unsigned int index,
		     struct ipv8_ifaddr *out);
void ipv8_addr_flush_net(const struct net *net);
void ipv8_addr_flush_oif(const struct net *net, int oif);
void ipv8_addr_flush(void);
unsigned int ipv8_addr_count(const struct net *net);

/* kernel/ipv8_dev.c */
int ipv8_dev_init(void);
void ipv8_dev_exit(void);
struct net_device *ipv8_dev_get(struct net *net);
struct ipv8_stats *ipv8_net_stats(const struct net *net);
bool ipv8_net_ip_forward(const struct net *net);
int ipv8_dev_xmit_oif(struct net *net, struct sk_buff *skb, int oif,
		      __be32 daddr_rn, __be32 daddr_la, bool scrub);
int ipv8_strip_shim_v4(struct sk_buff *skb);
int ipv8_dev_set_flags(const struct net *net, int ifindex, u32 flags);
bool ipv8_dev_is_outside(const struct net *net, int ifindex);

/* kernel/ipv8_netlink.c */
int ipv8_genl_init(void);
void ipv8_genl_exit(void);
void ipv8_nl_notify_rn_miss(struct net *net, __be32 rn, __be32 la);

/* kernel/ipv8_main.c */
int ipv8_rcv_skb(struct sk_buff *skb);
int ipv8_vrf_forward(struct sk_buff *skb, __be32 daddr_rn, int oif);
int ipv8_fragment_xmit(struct net *net, struct sk_buff *skb,
		       unsigned int link_mtu,
		       int (*xmit_fn)(struct net *, struct sk_buff *, void *),
		       void *ctx);

/* Shim + inner IPv4 header helpers (draft-thain-ipv8-04). */
static inline struct ipv8_shim *ipv8_shim_hdr(const struct sk_buff *skb)
{
	return (struct ipv8_shim *)skb->data;
}

static inline struct iphdr *ipv8_inner_ip4(const struct sk_buff *skb)
{
	return (struct iphdr *)(skb->data + IPV8_SHIM_LEN);
}

static inline bool ipv8_rn_is_drop(__be32 rn)
{
	u8 oct = (u8)(ntohl(rn) >> 24);

	return oct == IPV8_RN_SYSTEM_MASK || oct == IPV8_RN_SYSTEM;
}

static inline bool ipv8_rn_is_isolated_space(__be32 rn)
{
	u8 oct = (u8)(ntohl(rn) >> 24);

	return oct == IPV8_RN_SCOPED || oct == IPV8_RN_ROUTE_CONNECT;
}

static inline bool ipv8_rn_allows_wildcard(__be32 rn)
{
	u8 oct = (u8)(ntohl(rn) >> 24);

	return oct == IPV8_RN_PRIVATE_INTERNAL ||
	       oct == IPV8_RN_SCOPED ||
	       oct == IPV8_RN_RINE_PEERING;
}

static inline bool ipv8_rn_is_border_blocked(__be32 rn)
{
	u8 oct = (u8)(ntohl(rn) >> 24);

	return oct == IPV8_RN_PRIVATE_INTERNAL || oct == IPV8_RN_SCOPED;
}

static inline void ipv8_build_hdr(void *buf, __be32 srn, __be32 sla,
				  __be32 drn, __be32 dla, u8 ttl,
				  u8 proto, __be16 id, u16 ip4_tot_len)
{
	struct ipv8_shim *shim = (struct ipv8_shim *)buf;
	struct iphdr *ip4 = (struct iphdr *)((u8 *)buf + IPV8_SHIM_LEN);

	shim->ver_cf = ipv8_shim_mk_ver_cf(IPV8_VERSION, 0);
	shim->saddr_rn = srn;
	shim->daddr_rn = drn;

	memset(ip4, 0, sizeof(*ip4));
	ip4->version = 4;
	ip4->ihl = 5;
	ip4->tot_len = htons(ip4_tot_len);
	ip4->id = id;
	ip4->ttl = ttl;
	ip4->protocol = proto;
	ip4->saddr = sla;
	ip4->daddr = dla;
	ip_send_check(ip4);
}

/* kernel/ipv8_tunnel.c */
int ipv8_tunnel_init(void);
void ipv8_tunnel_exit(void);
int ipv8_tunnel_xmit(struct net *net, struct sk_buff *skb, __be32 dst_v4);

/* kernel/ipv8_frag.c */
struct sk_buff *ipv8_frag_reassemble(const struct net *net, struct sk_buff *skb);
void ipv8_frag_flush_net(const struct net *net);

/* kernel/ipv8_icmp.c */
void ipv8_icmp_send_error(struct net *net, struct sk_buff *orig_skb,
			  const struct ipv8_shim *orig_shim,
			  const struct iphdr *orig_ip4,
			  unsigned int orig_hlen, u8 type, u8 code);
void ipv8_icmp_send_frag_needed(struct net *net, struct sk_buff *orig_skb,
				__be16 mtu_be);
int ipv8_icmp_rcv(struct net *net, struct sk_buff *skb,
		  const struct ipv8_shim *shim, const struct iphdr *ip4,
		  unsigned int hlen);

/* kernel/ipv8_sock.c */
int ipv8_sock_init(void);
void ipv8_sock_exit(void);
int ipv8_sock_rcv(struct net *net, struct sk_buff *skb,
		  const struct ipv8_shim *shim, const struct iphdr *ip4,
		  unsigned int hlen);
__sum16 ipv8_l4_csum(__be32 srn, __be32 sla, __be32 drn, __be32 dla,
		     u8 proto, unsigned int len, const struct sk_buff *skb,
		     unsigned int off);
int ipv8_sock_xmit_skb(struct net *net, struct sk_buff *skb, __be32 drn,
		       u8 mode, int oif, __be32 tun, __be32 nexthop_la);
int ipv8_sock_xmit_finish(struct net *net, struct sk_buff *skb, __be32 drn,
			  u8 mode, int oif, __be32 tun, __be32 nexthop_la);
bool ipv8_sock_addr_local_ok(struct net *net, __be32 rn, __be32 la);

/* kernel/ipv8_tcp.c */
int ipv8_tcp_init(void);
void ipv8_tcp_exit(void);
int ipv8_tcp_create(struct net *net, struct socket *sock, int proto, int kern);
int ipv8_tcp_rcv(struct net *net, struct sk_buff *skb,
		 const struct ipv8_shim *shim, const struct iphdr *ip4,
		 unsigned int hlen);
void ipv8_tcp_pmtu_update(struct net *net, __be32 drn, __be32 dla, __be16 dport,
			  __be32 srn, __be32 sla, __be16 sport, u16 mtu);

#endif /* _IPV8_INTERNAL_H */
