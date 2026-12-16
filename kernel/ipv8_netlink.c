// SPDX-License-Identifier: GPL-2.0
/* Generic Netlink interface for IPv8 route management and statistics. */
#include <linux/kernel.h>
#include <linux/genetlink.h>
#include <linux/netlink.h>
#include <linux/if_ether.h>
#include <linux/uaccess.h>
#include <net/genetlink.h>
#include <net/sock.h>
#include <uapi/linux/ipv8.h>
#include "ipv8_internal.h"

static const struct nla_policy ipv8_policy[IPV8_ATTR_MAX + 1] = {
	[IPV8_ATTR_RN]		= { .type = NLA_U32 },
	[IPV8_ATTR_LA]		= { .type = NLA_U32 },
	[IPV8_ATTR_PREFIX]	= { .type = NLA_U32 },
	[IPV8_ATTR_FWD_MODE]	= { .type = NLA_U32 },
	[IPV8_ATTR_IFINDEX]	= { .type = NLA_U32 },
	[IPV8_ATTR_FLAGS]	= { .type = NLA_U32 },
	[IPV8_ATTR_TUNNEL_V4]	= { .type = NLA_U32 },
	[IPV8_ATTR_TTL]		= { .type = NLA_U8 },
	[IPV8_ATTR_TOS]		= { .type = NLA_U8 },
	[IPV8_ATTR_PROTOCOL]	= { .type = NLA_U8 },
	[IPV8_ATTR_SRC]		= { .type = NLA_BINARY,
				    .len = sizeof(struct ipv8_addr) },
	[IPV8_ATTR_DST]		= { .type = NLA_BINARY,
				    .len = sizeof(struct ipv8_addr) },
	[IPV8_ATTR_LLADDR]	= { .type = NLA_BINARY,
				    .len = ETH_ALEN },
	[IPV8_ATTR_GW_LA]	= { .type = NLA_U32 },
	[IPV8_ATTR_RN_MASK]	= { .type = NLA_U32 },
};

static int ipv8_route_add(struct sk_buff *skb, struct genl_info *info)
{
	struct ipv8_addr src = { }, dst = { };
	__be32 rn = 0, rn_mask = htonl(0xffffffffu), la = 0;
	__be32 gw_la = 0, tunnel_v4_dst = 0;
	u32 prefix = 0, mode = IPV8_FWD_NATIVE, oif = 0, flags = 0;
	int err;

	if (info->attrs[IPV8_ATTR_SRC]) {
		if (nla_len(info->attrs[IPV8_ATTR_SRC]) < sizeof(src))
			return -EINVAL;
		memcpy(&src, nla_data(info->attrs[IPV8_ATTR_SRC]), sizeof(src));
	}
	if (info->attrs[IPV8_ATTR_DST]) {
		if (nla_len(info->attrs[IPV8_ATTR_DST]) < sizeof(dst))
			return -EINVAL;
		memcpy(&dst, nla_data(info->attrs[IPV8_ATTR_DST]), sizeof(dst));
	}
	if (info->attrs[IPV8_ATTR_RN])
		rn = nla_get_be32(info->attrs[IPV8_ATTR_RN]);
	if (info->attrs[IPV8_ATTR_RN_MASK]) {
		rn_mask = nla_get_be32(info->attrs[IPV8_ATTR_RN_MASK]);
		if (!rn_mask)
			return -EINVAL;
	}
	if (info->attrs[IPV8_ATTR_LA])
		la = nla_get_be32(info->attrs[IPV8_ATTR_LA]);
	if (info->attrs[IPV8_ATTR_PREFIX]) {
		prefix = nla_get_u32(info->attrs[IPV8_ATTR_PREFIX]);
		if (prefix > IPV8_MAX_PREFIX_LEN)
			return -EINVAL;
	}
	if (info->attrs[IPV8_ATTR_FWD_MODE]) {
		mode = nla_get_u32(info->attrs[IPV8_ATTR_FWD_MODE]);
		if (mode > IPV8_FWD_VRF)
			return -EINVAL;
	}
	if (info->attrs[IPV8_ATTR_FLAGS])
		flags = nla_get_u32(info->attrs[IPV8_ATTR_FLAGS]);
	if (info->attrs[IPV8_ATTR_IFINDEX])
		oif = nla_get_u32(info->attrs[IPV8_ATTR_IFINDEX]);
	if (info->attrs[IPV8_ATTR_GW_LA])
		gw_la = nla_get_be32(info->attrs[IPV8_ATTR_GW_LA]);
	if (info->attrs[IPV8_ATTR_TUNNEL_V4])
		tunnel_v4_dst = nla_get_be32(info->attrs[IPV8_ATTR_TUNNEL_V4]);

	if (!rn)
		rn = dst.rn;
	if (!la)
		la = dst.la;
	if (!gw_la)
		gw_la = src.la;

	err = ipv8_fib_add(genl_info_net(info), rn, rn_mask, la, (u8)prefix,
			   (u8)mode, flags, (int)oif, gw_la, tunnel_v4_dst);
	return err ? err : 0;
}

static int ipv8_route_del(struct sk_buff *skb, struct genl_info *info)
{
	__be32 rn = 0, rn_mask = htonl(0xffffffffu), la = 0;
	u32 prefix = 0;

	if (info->attrs[IPV8_ATTR_RN])
		rn = nla_get_be32(info->attrs[IPV8_ATTR_RN]);
	if (info->attrs[IPV8_ATTR_RN_MASK]) {
		rn_mask = nla_get_be32(info->attrs[IPV8_ATTR_RN_MASK]);
		if (!rn_mask)
			return -EINVAL;
	}
	if (info->attrs[IPV8_ATTR_LA])
		la = nla_get_be32(info->attrs[IPV8_ATTR_LA]);
	if (info->attrs[IPV8_ATTR_PREFIX]) {
		prefix = nla_get_u32(info->attrs[IPV8_ATTR_PREFIX]);
		if (prefix > IPV8_MAX_PREFIX_LEN)
			return -EINVAL;
	}

	return ipv8_fib_del(genl_info_net(info), rn, rn_mask, la, (u8)prefix);
}

static int ipv8_route_get(struct sk_buff *skb, struct genl_info *info)
{
	struct ipv8_route rt = { };
	struct ipv8_route *match;
	__be32 rn = 0, la = 0;
	struct sk_buff *msg;
	bool found = false;
	void *hdr;

	if (info->attrs[IPV8_ATTR_RN])
		rn = nla_get_be32(info->attrs[IPV8_ATTR_RN]);
	if (info->attrs[IPV8_ATTR_LA])
		la = nla_get_be32(info->attrs[IPV8_ATTR_LA]);

	rcu_read_lock();
	match = ipv8_fib_lookup(genl_info_net(info), rn, la);
	if (match) {
		rt = *match;
		found = true;
	}
	rcu_read_unlock();

	if (!found)
		return -ENOENT;

	msg = genlmsg_new(NLMSG_DEFAULT_SIZE, GFP_KERNEL);
	if (!msg)
		return -ENOMEM;

	hdr = genlmsg_put(msg, info->snd_portid, info->snd_seq,
			  &ipv8_genl_family, 0, IPV8_CMD_ROUTE_GET);
	if (!hdr) {
		nlmsg_free(msg);
		return -EMSGSIZE;
	}

	if (nla_put_be32(msg, IPV8_ATTR_RN, rt.rn) ||
	    nla_put_be32(msg, IPV8_ATTR_RN_MASK, rt.rn_mask) ||
	    nla_put_be32(msg, IPV8_ATTR_LA, rt.la) ||
	    nla_put_u32(msg, IPV8_ATTR_PREFIX, rt.prefix_len) ||
	    nla_put_u32(msg, IPV8_ATTR_FWD_MODE, rt.fwd_mode) ||
	    nla_put_u32(msg, IPV8_ATTR_FLAGS, rt.flags) ||
	    nla_put_u32(msg, IPV8_ATTR_IFINDEX, (u32)rt.oif) ||
	    (rt.gw_la && nla_put_be32(msg, IPV8_ATTR_GW_LA, rt.gw_la)) ||
	    (rt.tunnel_v4_dst &&
	     nla_put_be32(msg, IPV8_ATTR_TUNNEL_V4, rt.tunnel_v4_dst))) {
		genlmsg_cancel(msg, hdr);
		nlmsg_free(msg);
		return -EMSGSIZE;
	}

	genlmsg_end(msg, hdr);
	return genlmsg_unicast(genl_info_net(info), msg, info->snd_portid);
}

static int ipv8_stat_get(struct sk_buff *skb, struct genl_info *info)
{
	struct ipv8_stats *ns = ipv8_net_stats(genl_info_net(info));
	static const struct {
		u32 attr;
		size_t off;
	} stats[] = {
		{ IPV8_STAT_RX_PKTS,		offsetof(struct ipv8_stats, rx_packets) },
		{ IPV8_STAT_RX_BYTES,		offsetof(struct ipv8_stats, rx_bytes) },
		{ IPV8_STAT_RX_DROPPED,		offsetof(struct ipv8_stats, rx_dropped) },
		{ IPV8_STAT_RX_V4_COMPAT,	offsetof(struct ipv8_stats, rx_v4_compat) },
		{ IPV8_STAT_TX_PKTS,		offsetof(struct ipv8_stats, tx_packets) },
		{ IPV8_STAT_TX_BYTES,		offsetof(struct ipv8_stats, tx_bytes) },
		{ IPV8_STAT_FWD_PKTS,		offsetof(struct ipv8_stats, fwd_packets) },
		{ IPV8_STAT_RX_TUN_PKTS,	offsetof(struct ipv8_stats, rx_tun_packets) },
		{ IPV8_STAT_TX_TUN_PKTS,	offsetof(struct ipv8_stats, tx_tun_packets) },
	};
	struct sk_buff *msg;
	void *hdr;
	size_t i;

	msg = genlmsg_new(NLMSG_DEFAULT_SIZE, GFP_KERNEL);
	if (!msg)
		return -ENOMEM;

	hdr = genlmsg_put(msg, info->snd_portid, info->snd_seq,
			  &ipv8_genl_family, 0, IPV8_CMD_STAT_GET);
	if (!hdr) {
		nlmsg_free(msg);
		return -EMSGSIZE;
	}

	for (i = 0; i < ARRAY_SIZE(stats); i++) {
		const atomic64_t *cnt = (const atomic64_t *)((const char *)ns +
							     stats[i].off);

		if (nla_put_u64_64bit(msg, stats[i].attr,
				      atomic64_read(cnt), 0)) {
			genlmsg_cancel(msg, hdr);
			nlmsg_free(msg);
			return -EMSGSIZE;
		}
	}

	genlmsg_end(msg, hdr);
	return genlmsg_unicast(genl_info_net(info), msg, info->snd_portid);
}

static int ipv8_nl_route_list(struct sk_buff *skb, struct netlink_callback *cb)
{
	struct ipv8_route rt = { };
	unsigned int idx = cb->args[0];
	void *hdr;

	while (!ipv8_fib_get_at(sock_net(cb->skb->sk), idx, &rt)) {
		hdr = genlmsg_put(skb, NETLINK_CB(cb->skb).portid,
				  cb->nlh->nlmsg_seq, &ipv8_genl_family,
				  NLM_F_MULTI, IPV8_CMD_ROUTE_LIST);
		if (!hdr)
			break;

		if (nla_put_be32(skb, IPV8_ATTR_RN, rt.rn) ||
		    nla_put_be32(skb, IPV8_ATTR_RN_MASK, rt.rn_mask) ||
		    nla_put_be32(skb, IPV8_ATTR_LA, rt.la) ||
		    nla_put_u32(skb, IPV8_ATTR_PREFIX, rt.prefix_len) ||
		    nla_put_u32(skb, IPV8_ATTR_FWD_MODE, rt.fwd_mode) ||
		    nla_put_u32(skb, IPV8_ATTR_FLAGS, rt.flags) ||
		    nla_put_u32(skb, IPV8_ATTR_IFINDEX, (u32)rt.oif) ||
		    (rt.gw_la && nla_put_be32(skb, IPV8_ATTR_GW_LA, rt.gw_la)) ||
		    (rt.tunnel_v4_dst &&
		     nla_put_be32(skb, IPV8_ATTR_TUNNEL_V4, rt.tunnel_v4_dst))) {
			genlmsg_cancel(skb, hdr);
			break;
		}

		genlmsg_end(skb, hdr);
		idx++;
	}

	cb->args[0] = idx;

	return skb->len;
}

/* Neighbor cache commands: (rn, la, oif) -> 6-byte link-layer address. */
static int ipv8_nl_neigh_add(struct sk_buff *skb, struct genl_info *info)
{
	__be32 rn = 0, la = 0;
	u32 oif = 0, flags = 0;
	const struct nlattr *ll;

	if (info->attrs[IPV8_ATTR_RN])
		rn = nla_get_be32(info->attrs[IPV8_ATTR_RN]);
	if (info->attrs[IPV8_ATTR_LA])
		la = nla_get_be32(info->attrs[IPV8_ATTR_LA]);
	if (info->attrs[IPV8_ATTR_IFINDEX])
		oif = nla_get_u32(info->attrs[IPV8_ATTR_IFINDEX]);
	if (info->attrs[IPV8_ATTR_FLAGS])
		flags = nla_get_u32(info->attrs[IPV8_ATTR_FLAGS]);

	ll = info->attrs[IPV8_ATTR_LLADDR];
	if (!ll || nla_len(ll) != ETH_ALEN)
		return -EINVAL;

	return ipv8_neigh_add(genl_info_net(info), rn, la, (int)oif, flags,
			      nla_data(ll));
}

static int ipv8_nl_neigh_del(struct sk_buff *skb, struct genl_info *info)
{
	__be32 rn = 0, la = 0;
	u32 oif = 0;

	if (info->attrs[IPV8_ATTR_RN])
		rn = nla_get_be32(info->attrs[IPV8_ATTR_RN]);
	if (info->attrs[IPV8_ATTR_LA])
		la = nla_get_be32(info->attrs[IPV8_ATTR_LA]);
	if (info->attrs[IPV8_ATTR_IFINDEX])
		oif = nla_get_u32(info->attrs[IPV8_ATTR_IFINDEX]);

	return ipv8_neigh_del(genl_info_net(info), rn, la, (int)oif);
}

static int ipv8_nl_neigh_get(struct sk_buff *skb, struct genl_info *info)
{
	struct ipv8_neigh neigh = { };
	__be32 rn = 0, la = 0;
	u32 oif = 0;
	struct sk_buff *msg;
	void *hdr;
	int err;

	if (info->attrs[IPV8_ATTR_RN])
		rn = nla_get_be32(info->attrs[IPV8_ATTR_RN]);
	if (info->attrs[IPV8_ATTR_LA])
		la = nla_get_be32(info->attrs[IPV8_ATTR_LA]);
	if (info->attrs[IPV8_ATTR_IFINDEX])
		oif = nla_get_u32(info->attrs[IPV8_ATTR_IFINDEX]);

	err = ipv8_neigh_get_one(genl_info_net(info), rn, la, (int)oif, &neigh);
	if (err)
		return err;

	msg = genlmsg_new(NLMSG_DEFAULT_SIZE, GFP_KERNEL);
	if (!msg)
		return -ENOMEM;

	hdr = genlmsg_put(msg, info->snd_portid, info->snd_seq,
			  &ipv8_genl_family, 0, IPV8_CMD_NEIGH_GET);
	if (!hdr) {
		nlmsg_free(msg);
		return -EMSGSIZE;
	}

	if (nla_put_be32(msg, IPV8_ATTR_RN, neigh.rn) ||
	    nla_put_be32(msg, IPV8_ATTR_LA, neigh.la) ||
	    nla_put_u32(msg, IPV8_ATTR_IFINDEX, (u32)neigh.oif) ||
	    nla_put_u32(msg, IPV8_ATTR_FLAGS, neigh.flags) ||
	    nla_put(msg, IPV8_ATTR_LLADDR, ETH_ALEN, neigh.lladdr)) {
		genlmsg_cancel(msg, hdr);
		nlmsg_free(msg);
		return -EMSGSIZE;
	}

	genlmsg_end(msg, hdr);
	return genlmsg_unicast(genl_info_net(info), msg, info->snd_portid);
}

static int ipv8_nl_neigh_list(struct sk_buff *skb, struct netlink_callback *cb)
{
	struct ipv8_neigh neigh = { };
	unsigned int idx = cb->args[0];
	void *hdr;

	while (!ipv8_neigh_get_at(sock_net(cb->skb->sk), idx, &neigh)) {
		hdr = genlmsg_put(skb, NETLINK_CB(cb->skb).portid,
				  cb->nlh->nlmsg_seq, &ipv8_genl_family,
				  NLM_F_MULTI, IPV8_CMD_NEIGH_LIST);
		if (!hdr)
			break;

		if (nla_put_be32(skb, IPV8_ATTR_RN, neigh.rn) ||
		    nla_put_be32(skb, IPV8_ATTR_LA, neigh.la) ||
		    nla_put_u32(skb, IPV8_ATTR_IFINDEX, (u32)neigh.oif) ||
		    nla_put_u32(skb, IPV8_ATTR_FLAGS, neigh.flags) ||
		    nla_put(skb, IPV8_ATTR_LLADDR, ETH_ALEN, neigh.lladdr)) {
			genlmsg_cancel(skb, hdr);
			break;
		}

		genlmsg_end(skb, hdr);
		idx++;
	}

	cb->args[0] = idx;

	return skb->len;
}

/* Local interface address commands: (rn, la/prefix_len, ifindex) -> flags. */
static int ipv8_nl_addr_add(struct sk_buff *skb, struct genl_info *info)
{
	__be32 rn = 0, la = 0;
	u32 prefix = 0, ifindex = 0, flags = 0;

	if (info->attrs[IPV8_ATTR_RN])
		rn = nla_get_be32(info->attrs[IPV8_ATTR_RN]);
	if (info->attrs[IPV8_ATTR_LA])
		la = nla_get_be32(info->attrs[IPV8_ATTR_LA]);
	if (info->attrs[IPV8_ATTR_PREFIX]) {
		prefix = nla_get_u32(info->attrs[IPV8_ATTR_PREFIX]);
		if (prefix > IPV8_MAX_PREFIX_LEN)
			return -EINVAL;
	}
	if (info->attrs[IPV8_ATTR_IFINDEX])
		ifindex = nla_get_u32(info->attrs[IPV8_ATTR_IFINDEX]);
	if (info->attrs[IPV8_ATTR_FLAGS])
		flags = nla_get_u32(info->attrs[IPV8_ATTR_FLAGS]);

	return ipv8_addr_add(genl_info_net(info), rn, la, (u8)prefix,
			     (int)ifindex, flags);
}

static int ipv8_nl_addr_del(struct sk_buff *skb, struct genl_info *info)
{
	__be32 rn = 0, la = 0;
	u32 prefix = 0, ifindex = 0;

	if (info->attrs[IPV8_ATTR_RN])
		rn = nla_get_be32(info->attrs[IPV8_ATTR_RN]);
	if (info->attrs[IPV8_ATTR_LA])
		la = nla_get_be32(info->attrs[IPV8_ATTR_LA]);
	if (info->attrs[IPV8_ATTR_PREFIX]) {
		prefix = nla_get_u32(info->attrs[IPV8_ATTR_PREFIX]);
		if (prefix > IPV8_MAX_PREFIX_LEN)
			return -EINVAL;
	}
	if (info->attrs[IPV8_ATTR_IFINDEX])
		ifindex = nla_get_u32(info->attrs[IPV8_ATTR_IFINDEX]);

	return ipv8_addr_del(genl_info_net(info), rn, la, (u8)prefix,
			     (int)ifindex);
}

static int ipv8_nl_addr_list(struct sk_buff *skb, struct netlink_callback *cb)
{
	struct ipv8_ifaddr addr = { };
	unsigned int idx = cb->args[0];
	void *hdr;

	while (!ipv8_addr_get_at(sock_net(cb->skb->sk), idx, &addr)) {
		hdr = genlmsg_put(skb, NETLINK_CB(cb->skb).portid,
				  cb->nlh->nlmsg_seq, &ipv8_genl_family,
				  NLM_F_MULTI, IPV8_CMD_ADDR_LIST);
		if (!hdr)
			break;

		if (nla_put_be32(skb, IPV8_ATTR_RN, addr.rn) ||
		    nla_put_be32(skb, IPV8_ATTR_LA, addr.la) ||
		    nla_put_u32(skb, IPV8_ATTR_PREFIX, addr.prefix_len) ||
		    nla_put_u32(skb, IPV8_ATTR_IFINDEX, (u32)addr.ifindex) ||
		    nla_put_u32(skb, IPV8_ATTR_FLAGS, addr.flags)) {
			genlmsg_cancel(skb, hdr);
			break;
		}

		genlmsg_end(skb, hdr);
		idx++;
	}

	cb->args[0] = idx;

	return skb->len;
}

static int ipv8_nl_dev_set(struct sk_buff *skb, struct genl_info *info)
{
	u32 ifindex = 0, flags = 0;

	if (!info->attrs[IPV8_ATTR_IFINDEX])
		return -EINVAL;
	ifindex = nla_get_u32(info->attrs[IPV8_ATTR_IFINDEX]);
	if (info->attrs[IPV8_ATTR_FLAGS])
		flags = nla_get_u32(info->attrs[IPV8_ATTR_FLAGS]);

	return ipv8_dev_set_flags(genl_info_net(info), (int)ifindex, flags);
}

static const struct genl_ops ipv8_ops[] = {
	{
		.cmd = IPV8_CMD_ROUTE_ADD,
		.flags = GENL_ADMIN_PERM,
		.doit = ipv8_route_add,
	}, {
		.cmd = IPV8_CMD_ROUTE_DEL,
		.flags = GENL_ADMIN_PERM,
		.doit = ipv8_route_del,
	}, {
		.cmd = IPV8_CMD_ROUTE_GET,
		.doit = ipv8_route_get,
	}, {
		.cmd = IPV8_CMD_STAT_GET,
		.doit = ipv8_stat_get,
	}, {
		.cmd = IPV8_CMD_ROUTE_LIST,
		.dumpit = ipv8_nl_route_list,
	}, {
		.cmd = IPV8_CMD_NEIGH_ADD,
		.flags = GENL_ADMIN_PERM,
		.doit = ipv8_nl_neigh_add,
	}, {
		.cmd = IPV8_CMD_NEIGH_DEL,
		.flags = GENL_ADMIN_PERM,
		.doit = ipv8_nl_neigh_del,
	}, {
		.cmd = IPV8_CMD_NEIGH_GET,
		.doit = ipv8_nl_neigh_get,
	}, {
		.cmd = IPV8_CMD_NEIGH_LIST,
		.dumpit = ipv8_nl_neigh_list,
	}, {
		.cmd = IPV8_CMD_ADDR_ADD,
		.flags = GENL_ADMIN_PERM,
		.doit = ipv8_nl_addr_add,
	}, {
		.cmd = IPV8_CMD_ADDR_DEL,
		.flags = GENL_ADMIN_PERM,
		.doit = ipv8_nl_addr_del,
	}, {
		.cmd = IPV8_CMD_ADDR_LIST,
		.dumpit = ipv8_nl_addr_list,
	}, {
		.cmd = IPV8_CMD_DEV_SET,
		.flags = GENL_ADMIN_PERM,
		.doit = ipv8_nl_dev_set,
	},
};

static const struct genl_multicast_group ipv8_mcgrps[] = {
	{ .name = IPV8_MCGRP_EVENTS },
};

static DEFINE_RATELIMIT_STATE(ipv8_miss_rl, HZ, 10);

void ipv8_nl_notify_rn_miss(struct net *net, __be32 rn, __be32 la)
{
	struct sk_buff *msg;
	void *hdr;

	if (!net || !__ratelimit(&ipv8_miss_rl))
		return;

	msg = genlmsg_new(NLMSG_DEFAULT_SIZE, GFP_ATOMIC);
	if (!msg)
		return;

	hdr = genlmsg_put(msg, 0, 0, &ipv8_genl_family, 0, IPV8_CMD_RN_MISS);
	if (!hdr) {
		nlmsg_free(msg);
		return;
	}

	if (nla_put_be32(msg, IPV8_ATTR_RN, rn) ||
	    nla_put_be32(msg, IPV8_ATTR_LA, la)) {
		genlmsg_cancel(msg, hdr);
		nlmsg_free(msg);
		return;
	}

	genlmsg_end(msg, hdr);
	genlmsg_multicast_netns(&ipv8_genl_family, net, msg, 0, 0, GFP_ATOMIC);
}

struct genl_family ipv8_genl_family = {
	.name		= IPV8_GENL_NAME,
	.version	= IPV8_GENL_VERSION,
	.hdrsize	= 0,
	.maxattr	= IPV8_ATTR_MAX,
	.mcgrps		= ipv8_mcgrps,
	.n_mcgrps	= ARRAY_SIZE(ipv8_mcgrps),
	.netnsok	= true,
	.module		= THIS_MODULE,
	.policy		= ipv8_policy,
	.n_ops		= ARRAY_SIZE(ipv8_ops),
	.ops		= ipv8_ops,
};

int ipv8_genl_init(void)
{
	return genl_register_family(&ipv8_genl_family);
}

void ipv8_genl_exit(void)
{
	genl_unregister_family(&ipv8_genl_family);
}
