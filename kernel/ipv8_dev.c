// SPDX-License-Identifier: GPL-2.0
/* Virtual IPv8 network device (ipv80). */
#include <linux/kernel.h>
#include <linux/slab.h>
#include <linux/etherdevice.h>
#include <linux/if_arp.h>
#include <linux/rcupdate.h>
#include <linux/netdevice.h>
#include <linux/udp.h>
#include <linux/tcp.h>
#include <net/checksum.h>
#include <net/net_namespace.h>
#include <net/netns/generic.h>
#include "ipv8_internal.h"

struct ipv8_net {
	struct net_device *dev;
	struct ipv8_stats stats;
	struct ctl_table_header *sysctl_hdr;
	struct ctl_table sysctl_tbl[2];
	int ip_forward;
};

struct ipv8_if_policy {
	struct list_head list;
	struct rcu_head rcu;
	const struct net *net;
	int ifindex;
	u32 flags;
};

static LIST_HEAD(ipv8_if_pol_list);
static DEFINE_SPINLOCK(ipv8_if_pol_lock);

int ipv8_dev_set_flags(const struct net *net, int ifindex, u32 flags)
{
	struct ipv8_if_policy *pol, *cur;
	unsigned long irq_flags;

	if (!net || ifindex <= 0 || (flags & ~IPV8_IF_F_OUTSIDE))
		return -EINVAL;

	pol = kzalloc(sizeof(*pol), GFP_KERNEL);
	if (!pol)
		return -ENOMEM;
	pol->net = net;
	pol->ifindex = ifindex;
	pol->flags = flags;

	spin_lock_irqsave(&ipv8_if_pol_lock, irq_flags);
	list_for_each_entry(cur, &ipv8_if_pol_list, list) {
		if (net_eq(cur->net, net) && cur->ifindex == ifindex) {
			list_del_rcu(&cur->list);
			kfree_rcu(cur, rcu);
			break;
		}
	}
	if (flags)
		list_add_rcu(&pol->list, &ipv8_if_pol_list);
	spin_unlock_irqrestore(&ipv8_if_pol_lock, irq_flags);

	if (!flags)
		kfree(pol);
	return 0;
}

bool ipv8_dev_is_outside(const struct net *net, int ifindex)
{
	struct ipv8_if_policy *cur;
	bool outside = false;

	if (!net || ifindex <= 0)
		return false;

	rcu_read_lock();
	list_for_each_entry_rcu(cur, &ipv8_if_pol_list, list) {
		if (net_eq(cur->net, net) && cur->ifindex == ifindex) {
			outside = (cur->flags & IPV8_IF_F_OUTSIDE) != 0;
			break;
		}
	}
	rcu_read_unlock();
	return outside;
}

static void ipv8_if_pol_flush(const struct net *net, int ifindex)
{
	struct ipv8_if_policy *cur, *tmp;
	unsigned long irq_flags;
	bool removed = false;

	spin_lock_irqsave(&ipv8_if_pol_lock, irq_flags);
	list_for_each_entry_safe(cur, tmp, &ipv8_if_pol_list, list) {
		if (net && !net_eq(cur->net, net))
			continue;
		if (ifindex > 0 && cur->ifindex != ifindex)
			continue;
		list_del_rcu(&cur->list);
		kfree_rcu(cur, rcu);
		removed = true;
	}
	spin_unlock_irqrestore(&ipv8_if_pol_lock, irq_flags);
	if (!net && removed)
		rcu_barrier();
}

static int ipv8_zero;
static int ipv8_one = 1;
static unsigned int ipv8_net_id;

int ipv8_strip_shim_v4(struct sk_buff *skb)
{
	const struct ipv8_shim *shim;
	struct iphdr *ip4;
	unsigned int ip4_len, l4_len;

	if (skb->len < IPV8_MIN_HDR_LEN)
		return -EINVAL;
	if (skb_ensure_writable(skb, skb->len))
		return -ENOMEM;

	shim = ipv8_shim_hdr(skb);
	ip4 = ipv8_inner_ip4(skb);
	ip4_len = ip4->ihl * 4;
	if (skb->len < IPV8_SHIM_LEN + ip4_len)
		return -EINVAL;
	l4_len = skb->len - IPV8_SHIM_LEN - ip4_len;

	if ((shim->saddr_rn || shim->daddr_rn) &&
	    ip4->protocol == IPPROTO_UDP && l4_len >= sizeof(struct udphdr)) {
		struct udphdr *uh = (struct udphdr *)((u8 *)ip4 + ip4_len);

		if (uh->check) {
			uh->check = 0;
			uh->check = csum_tcpudp_magic(ip4->saddr, ip4->daddr,
						      l4_len, IPPROTO_UDP,
						      skb_checksum(skb,
							IPV8_SHIM_LEN + ip4_len,
							l4_len, 0));
			if (!uh->check)
				uh->check = CSUM_MANGLED_0;
		}
	} else if ((shim->saddr_rn || shim->daddr_rn) &&
		   ip4->protocol == IPPROTO_TCP &&
		   l4_len >= sizeof(struct tcphdr)) {
		struct tcphdr *th = (struct tcphdr *)((u8 *)ip4 + ip4_len);

		th->check = 0;
		th->check = csum_tcpudp_magic(ip4->saddr, ip4->daddr,
					      l4_len, IPPROTO_TCP,
					      skb_checksum(skb,
						IPV8_SHIM_LEN + ip4_len,
						l4_len, 0));
	}

	skb_pull(skb, IPV8_SHIM_LEN);
	return 0;
}

struct ipv8_oif_frag_ctx {
	int oif;
	__be32 daddr_rn;
	__be32 daddr_la;
	bool scrub;
};

static int ipv8_dev_frag_xmit_cb(struct net *net, struct sk_buff *skb,
				 void *arg)
{
	const struct ipv8_oif_frag_ctx *ctx = arg;

	return ipv8_dev_xmit_oif(net, skb, ctx->oif, ctx->daddr_rn,
				 ctx->daddr_la, ctx->scrub);
}

/*
 * Forward @skb out of @oif, stamping the neighbor cache link-layer address into
 * the L2 header when one is known (ARP8-style resolution).  Always consumes
 * @skb.  Returns 0 on success or a negative errno.
 */
int ipv8_dev_xmit_oif(struct net *net, struct sk_buff *skb, int oif,
		      __be32 daddr_rn, __be32 daddr_la, bool scrub)
{
	struct ipv8_neigh neigh;
	const u8 *lladdr = NULL;
	struct net_device *out;
	bool has_ll = false, v4_only = false;
	__be16 eth_proto = htons(ETH_P_IPV8);
	int err;

	if (oif <= 0)
		return -EINVAL;

	if (ipv8_dev_is_outside(net, oif) && pskb_may_pull(skb, IPV8_SHIM_LEN)) {
		const struct ipv8_shim *shim = ipv8_shim_hdr(skb);

		if (ipv8_rn_is_border_blocked(shim->saddr_rn) ||
		    ipv8_rn_is_border_blocked(shim->daddr_rn)) {
			kfree_skb(skb);
			return -EACCES;
		}
	}

	rcu_read_lock();
	out = dev_get_by_index_rcu(net, oif);
	if (!out) {
		rcu_read_unlock();
		kfree_skb(skb);
		return -ENODEV;
	}
	if (skb->len > out->mtu) {
		unsigned int out_mtu = out->mtu;
		const struct iphdr *ip4;

		rcu_read_unlock();
		if (pskb_may_pull(skb, IPV8_MIN_HDR_LEN)) {
			ip4 = ipv8_inner_ip4(skb);
			if (ip4->frag_off & htons(IP_DF)) {
				unsigned int inner_mtu = out_mtu > IPV8_SHIM_LEN ?
					out_mtu - IPV8_SHIM_LEN : 68u;

				ipv8_icmp_send_frag_needed(net, skb,
							   htons((u16)inner_mtu));
				kfree_skb(skb);
				return -EMSGSIZE;
			}
		}
		{
			struct ipv8_oif_frag_ctx ctx = {
				.oif = oif,
				.daddr_rn = daddr_rn,
				.daddr_la = daddr_la,
				.scrub = scrub,
			};

			return ipv8_fragment_xmit(net, skb, out_mtu,
						  ipv8_dev_frag_xmit_cb, &ctx);
		}
	}
	if (out->addr_len == ETH_ALEN) {
		if (!ipv8_neigh_get_one(net, daddr_rn, daddr_la, oif, &neigh)) {
			lladdr = neigh.lladdr;
			has_ll = true;
			v4_only = (neigh.flags & IPV8_NEIGH_FLAG_V4_ONLY) != 0;
		} else {
			dev_hold(out);
			rcu_read_unlock();
			if (scrub)
				skb_scrub_packet(skb, false);
			err = ipv8_arp_resolve_xmit(net, out, skb, daddr_rn,
						    daddr_la);
			dev_put(out);
			return err;
		}
	}
	dev_hold(out);
	rcu_read_unlock();

	if (scrub)
		skb_scrub_packet(skb, false);
	if (v4_only) {
		err = ipv8_strip_shim_v4(skb);
		if (err) {
			dev_put(out);
			kfree_skb(skb);
			return err;
		}
		eth_proto = htons(ETH_P_IP);
	}
	if (has_ll && skb_cow_head(skb, LL_RESERVED_SPACE(out)) < 0) {
		dev_put(out);
		kfree_skb(skb);
		return -ENOMEM;
	}
	skb->dev = out;
	skb->protocol = eth_proto;
	skb_reset_network_header(skb);
	if (has_ll)
		dev_hard_header(skb, out, ntohs(eth_proto), lladdr,
				out->dev_addr, skb->len);
	err = dev_queue_xmit(skb);
	dev_put(out);

	return err;
}

static netdev_tx_t ipv8_xmit(struct sk_buff *skb, struct net_device *dev)
{
	u8 hdr_buf[IPV8_SHIM_LEN + 60];
	struct ipv8_shim *shim;
	struct iphdr *ip4;
	struct ipv8_route *rt;
	unsigned int ip4_len, hlen;
	u8 fwd_mode;
	int oif;
	__be32 nexthop_la;
	__be32 tunnel_v4_dst;
	struct ipv8_stats *st = ipv8_net_stats(dev_net(dev));

	if (skb->len < IPV8_MIN_HDR_LEN)
		goto drop;

	shim = skb_header_pointer(skb, 0, IPV8_MIN_HDR_LEN, hdr_buf);
	if (!shim)
		goto drop;

	ip4 = (struct iphdr *)((u8 *)shim + IPV8_SHIM_LEN);
	if (ipv8_shim_ver(shim) != IPV8_VERSION ||
	    ip4->version != 4 || ip4->ihl < 5)
		goto drop;

	ip4_len = ip4->ihl * 4;
	hlen = IPV8_SHIM_LEN + ip4_len;
	if (hlen > skb->len || ntohs(ip4->tot_len) < ip4_len)
		goto drop;

	shim = skb_header_pointer(skb, 0, hlen, hdr_buf);
	if (!shim)
		goto drop;
	ip4 = (struct iphdr *)((u8 *)shim + IPV8_SHIM_LEN);
	if (ip_fast_csum((const void *)ip4, ip4->ihl) != 0)
		goto drop;

	rcu_read_lock();
	rt = ipv8_fib_lookup(dev_net(dev), shim->daddr_rn, ip4->daddr);
	if (!rt) {
		rcu_read_unlock();
		goto drop;
	}
	fwd_mode = rt->fwd_mode;
	oif = rt->oif;
	tunnel_v4_dst = rt->tunnel_v4_dst;
	nexthop_la = rt->gw_la ? rt->gw_la : ip4->daddr;
	rcu_read_unlock();

	atomic64_inc(&st->tx_packets);
	atomic64_add(skb->len, &st->tx_bytes);

	if (fwd_mode == IPV8_FWD_VRF) {
		ipv8_vrf_forward(skb, shim->daddr_rn, oif);
		return NETDEV_TX_OK;
	}

	if (tunnel_v4_dst != 0) {
		ipv8_tunnel_xmit(dev_net(dev), skb, tunnel_v4_dst);
		return NETDEV_TX_OK;
	}

	if (oif > 0 && oif != dev->ifindex) {
		__be32 nh_rn = (nexthop_la != ip4->daddr) ?
			htonl(0xffffffffu) : shim->daddr_rn;

		if (ipv8_dev_xmit_oif(dev_net(dev), skb, oif, nh_rn,
				      nexthop_la, true) < 0) {
			dev->stats.tx_dropped++;
			atomic64_inc(&st->rx_dropped);
		}
		return NETDEV_TX_OK;
	}

	atomic64_inc(&st->fwd_packets);
	kfree_skb(skb);
	return NETDEV_TX_OK;

drop:
	dev->stats.tx_dropped++;
	atomic64_inc(&st->rx_dropped);
	kfree_skb(skb);
	return NETDEV_TX_OK;
}

static void ipv8_get_stats64(struct net_device *dev,
			     struct rtnl_link_stats64 *st)
{
	st->rx_packets = (u64)atomic64_read(&ipv8_stats.rx_packets);
	st->rx_bytes = (u64)atomic64_read(&ipv8_stats.rx_bytes);
	st->tx_packets = (u64)atomic64_read(&ipv8_stats.tx_packets);
	st->tx_bytes = (u64)atomic64_read(&ipv8_stats.tx_bytes);
	st->rx_dropped = (u64)atomic64_read(&ipv8_stats.rx_dropped);
	st->tx_errors = st->rx_dropped;
}

static int ipv8_ndev_init(struct net_device *dev)
{
	return ipv8_dev_init_tstats(dev);
}

static void ipv8_ndev_uninit(struct net_device *dev)
{
	ipv8_dev_free_tstats(dev);
}

static const struct net_device_ops ipv8_netdev_ops = {
	.ndo_start_xmit		= ipv8_xmit,
	.ndo_get_stats64	= ipv8_get_stats64,
	.ndo_init		= ipv8_ndev_init,
	.ndo_uninit		= ipv8_ndev_uninit,
};

static void ipv8_setup(struct net_device *dev)
{
	ether_setup(dev);
	eth_hw_addr_random(dev);
	dev->type = ARPHRD_NONE;
	dev->hard_header_len = 0;
	dev->addr_len = 0;
	dev->header_ops = NULL;
	dev->mtu = 9000;
	dev->flags = IFF_NOARP;
	dev->priv_flags |= IFF_LIVE_ADDR_CHANGE;
	netif_keep_dst(dev);
	dev->netdev_ops = &ipv8_netdev_ops;
}

struct net_device *ipv8_dev_get(struct net *net)
{
	return ((struct ipv8_net *)net_generic(net, ipv8_net_id))->dev;
}

struct ipv8_stats *ipv8_net_stats(const struct net *net)
{
	if (!net)
		return &ipv8_stats;
	return &((struct ipv8_net *)net_generic(net, ipv8_net_id))->stats;
}

bool ipv8_net_ip_forward(const struct net *net)
{
	const struct ipv8_net *in;

	if (!net)
		return false;
	in = net_generic(net, ipv8_net_id);
	return READ_ONCE(in->ip_forward) != 0;
}

static int __net_init ipv8_dev_net_init(struct net *net)
{
	struct ipv8_net *in = net_generic(net, ipv8_net_id);
	struct net_device *dev;

	dev = alloc_netdev(0, IPV8_DEV_NAME, NET_NAME_UNKNOWN, ipv8_setup);
	if (!dev)
		return -ENOMEM;

	dev_net_set(dev, net);
	ipv8_dev_set_netns_immutable(dev);
	dev->max_mtu = 65535;
	dev->min_mtu = 68;

	if (register_netdev(dev)) {
		free_netdev(dev);
		return -ENODEV;
	}

	in->ip_forward = 0;
	memset(in->sysctl_tbl, 0, sizeof(in->sysctl_tbl));
	in->sysctl_tbl[0].procname = "ip_forward";
	in->sysctl_tbl[0].data = &in->ip_forward;
	in->sysctl_tbl[0].maxlen = sizeof(int);
	in->sysctl_tbl[0].mode = 0644;
	in->sysctl_tbl[0].proc_handler = proc_dointvec_minmax;
	in->sysctl_tbl[0].extra1 = &ipv8_zero;
	in->sysctl_tbl[0].extra2 = &ipv8_one;

	in->sysctl_hdr = ipv8_register_net_sysctl(net, "net/ipv8",
						  in->sysctl_tbl, 1);
	if (!in->sysctl_hdr) {
		unregister_netdev(dev);
		free_netdev(dev);
		return -ENOMEM;
	}

	in->dev = dev;
	return 0;
}

static void __net_exit ipv8_dev_net_exit(struct net *net)
{
	struct ipv8_net *in = net_generic(net, ipv8_net_id);

	if (in->sysctl_hdr) {
		unregister_net_sysctl_table(in->sysctl_hdr);
		in->sysctl_hdr = NULL;
	}
	if (in->dev) {
		unregister_netdev(in->dev);
		free_netdev(in->dev);
		in->dev = NULL;
	}
	ipv8_addr_flush_net(net);
	ipv8_arp_flush_net(net);
	ipv8_frag_flush_net(net);
	ipv8_if_pol_flush(net, 0);
	ipv8_neigh_flush_net(net);
	ipv8_fib_flush_net(net);
}

static struct pernet_operations ipv8_dev_net_ops = {
	.init	= ipv8_dev_net_init,
	.exit	= ipv8_dev_net_exit,
	.id	= &ipv8_net_id,
	.size	= sizeof(struct ipv8_net),
};

static int ipv8_netdev_event(struct notifier_block *nb, unsigned long event,
			     void *ptr)
{
	struct net_device *dev = netdev_notifier_info_to_dev(ptr);
	struct net *net = dev_net(dev);

	if (event == NETDEV_UNREGISTER) {
		ipv8_fib_flush_oif(net, dev->ifindex);
		ipv8_arp_flush_oif(net, dev->ifindex);
		ipv8_if_pol_flush(net, dev->ifindex);
		ipv8_neigh_flush_oif(net, dev->ifindex);
		ipv8_addr_flush_oif(net, dev->ifindex);
	}
	return NOTIFY_DONE;
}

static struct notifier_block ipv8_netdev_notifier = {
	.notifier_call = ipv8_netdev_event,
};

int ipv8_dev_init(void)
{
	int err;

	err = register_pernet_device(&ipv8_dev_net_ops);
	if (err)
		return err;

	err = register_netdevice_notifier(&ipv8_netdev_notifier);
	if (err) {
		unregister_pernet_device(&ipv8_dev_net_ops);
		return err;
	}
	return 0;
}

void ipv8_dev_exit(void)
{
	unregister_netdevice_notifier(&ipv8_netdev_notifier);
	unregister_pernet_device(&ipv8_dev_net_ops);
	ipv8_if_pol_flush(NULL, 0);
}
