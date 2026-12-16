// SPDX-License-Identifier: GPL-2.0
/* IPv8 8-over-4 transport: encapsulation and decapsulation (draft-thain-ipv8-04 §7.3, §11.11). */
#include <linux/module.h>
#include <linux/skbuff.h>
#include <linux/ip.h>
#include <linux/netdevice.h>
#include <net/ip.h>
#include <net/ip_tunnels.h>
#include <net/protocol.h>
#include <net/route.h>
#include <net/flow.h>
#include "ipv8_internal.h"

/* Decapsulation: an IPv4 payload carrying IPPROTO_IPV8. */
static int ipv8_ip4_rcv(struct sk_buff *skb)
{
	struct net *net = skb->dev ? dev_net(skb->dev) : &init_net;
	struct ipv8_stats *st = ipv8_net_stats(net);
	const struct iphdr *outer;
	__be32 outer_saddr;

	/*
	 * Only accept 8-in-4 packets from an IPv4 address this host actually
	 * peers with (the tunnel destination of some FIB route), so an unrelated
	 * IPv4 host cannot inject IPv8 traffic.
	 */
	outer = ip_hdr(skb);
	outer_saddr = outer->saddr;
	if (!ipv8_fib_has_tunnel_peer(net, outer_saddr)) {
		atomic64_inc(&st->rx_dropped);
		kfree_skb(skb);
		return NET_RX_DROP;
	}

	if (!pskb_may_pull(skb, IPV8_MIN_HDR_LEN)) {
		atomic64_inc(&st->rx_dropped);
		kfree_skb(skb);
		return NET_RX_DROP;
	}

	skb_scrub_packet(skb, false);
	skb_reset_network_header(skb);
	skb->protocol = htons(ETH_P_IPV8);
	atomic64_inc(&st->rx_tun_packets);

	return ipv8_rcv_skb(skb);
}

static struct net_protocol ipv8_ip4_protocol = {
	.handler	= ipv8_ip4_rcv,
	.no_policy	= 1,
};

static int ipv8_tunnel_frag_xmit_cb(struct net *net, struct sk_buff *skb,
				    void *arg)
{
	__be32 dst_v4 = *(__be32 *)arg;

	return ipv8_tunnel_xmit(net, skb, dst_v4);
}

/*
 * Encapsulation: wrap an IPv8 packet in a plain IPv4 header via the kernel's
 * iptunnel_xmit() helper (which scrubs skb/IPCB, sets dst, and calls ip_local_out).
 * Always consumes @skb.
 */
int ipv8_tunnel_xmit(struct net *net, struct sk_buff *skb, __be32 dst_v4)
{
	struct flowi4 fl4 = { };
	struct rtable *rt;
	unsigned int outer_mtu, inner_limit;
	int err;

	fl4.daddr = dst_v4;
	fl4.flowi4_proto = IPPROTO_IPV8;

	rt = ip_route_output_key(net, &fl4);
	if (IS_ERR(rt)) {
		err = PTR_ERR(rt);
		kfree_skb(skb);
		return err;
	}

	outer_mtu = dst_mtu(&rt->dst);
	inner_limit = outer_mtu > sizeof(struct iphdr) ?
		outer_mtu - sizeof(struct iphdr) : 0;

	if (inner_limit && skb->len > inner_limit) {
		ip_rt_put(rt);
		if (pskb_may_pull(skb, IPV8_MIN_HDR_LEN)) {
			const struct iphdr *ip4 = ipv8_inner_ip4(skb);

			if (ip4->frag_off & htons(IP_DF)) {
				unsigned int inner_mtu =
					inner_limit > IPV8_SHIM_LEN ?
					inner_limit - IPV8_SHIM_LEN : 68u;

				ipv8_icmp_send_frag_needed(net, skb,
							   htons((u16)inner_mtu));
				kfree_skb(skb);
				return -EMSGSIZE;
			}
		}
		return ipv8_fragment_xmit(net, skb, inner_limit,
					  ipv8_tunnel_frag_xmit_cb, &dst_v4);
	}

	err = skb_cow_head(skb, sizeof(struct iphdr) + LL_MAX_HEADER);
	if (err) {
		ip_rt_put(rt);
		kfree_skb(skb);
		return err;
	}

	skb_reset_inner_headers(skb);
	skb->dev = ipv8_dev_get(net);
	atomic64_inc(&ipv8_net_stats(net)->tx_tun_packets);
	ipv8_iptunnel_xmit(NULL, rt, skb, fl4.saddr, dst_v4, IPPROTO_IPV8,
			   0, 64, 0, false);
	return 0;
}

int ipv8_tunnel_init(void)
{
	return inet_add_protocol(&ipv8_ip4_protocol, IPPROTO_IPV8);
}

void ipv8_tunnel_exit(void)
{
	inet_del_protocol(&ipv8_ip4_protocol, IPPROTO_IPV8);
}
