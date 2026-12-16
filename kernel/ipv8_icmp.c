// SPDX-License-Identifier: GPL-2.0
/* IPv8 ICMPv8: echo reply plus TTL-exceeded / net-unreachable errors. */
#include <linux/module.h>
#include <linux/skbuff.h>
#include <linux/ip.h>
#include <linux/icmp.h>
#include <linux/netdevice.h>
#include <net/ip.h>
#include "ipv8_internal.h"

/*
 * Shared transmit helper for locally generated IPv8 packets.  The caller owns
 * @nskb: it is either consumed here or freed.
 */
static void ipv8_icmp_xmit(struct net *net, struct sk_buff *nskb,
			   __be32 daddr_rn, __be32 daddr_la)
{
	struct ipv8_route *rt;
	__be32 nexthop_la;
	__be32 tunnel_v4_dst;
	int oif;

	rcu_read_lock();
	rt = ipv8_fib_lookup(net, daddr_rn, daddr_la);
	if (!rt) {
		rcu_read_unlock();
		kfree_skb(nskb);
		return;
	}

	tunnel_v4_dst = rt->tunnel_v4_dst;
	oif = rt->oif;
	nexthop_la = rt->gw_la ? rt->gw_la : daddr_la;
	rcu_read_unlock();

	if (tunnel_v4_dst != 0) {
		ipv8_tunnel_xmit(net, nskb, tunnel_v4_dst);
		return;
	}

	if (oif > 0) {
		ipv8_dev_xmit_oif(net, nskb, oif, daddr_rn, nexthop_la, false);
		return;
	}

	kfree_skb(nskb);
}

/*
 * Build an ICMPv8 error message quoting the original packet (header plus up to
 * 8 bytes of payload, as RFC 792 prescribes) and send it back to the source.
 */
static DEFINE_RATELIMIT_STATE(ipv8_icmp_rl, HZ, 20);

void ipv8_icmp_send_error(struct net *net, struct sk_buff *orig_skb,
			  const struct ipv8hdr *orig_iph, unsigned int orig_hlen,
			  u8 type, u8 code)
{
	struct sk_buff *nskb;
	struct ipv8hdr *iph;
	struct icmphdr *ic;
	unsigned int quote;
	char *p;
	__be32 srn = 0, sla = 0;

	if (orig_skb->pkt_type != PACKET_HOST)
		return;

	ratelimit_set_flags(&ipv8_icmp_rl, RATELIMIT_MSG_ON_RELEASE);
	if (!__ratelimit(&ipv8_icmp_rl))
		return;

	/* Never answer an ICMP error with another ICMP error. */
	if (orig_iph->protocol == IPPROTO_ICMP) {
		const struct icmphdr *oic;

		if (!pskb_may_pull(orig_skb, orig_hlen + sizeof(*oic)))
			return;
		/* pskb_may_pull() may have reallocated skb->head. */
		orig_iph = (const struct ipv8hdr *)orig_skb->data;
		oic = (const struct icmphdr *)(orig_skb->data + orig_hlen);
		switch (oic->type) {
		case ICMP_DEST_UNREACH:
		case ICMP_SOURCE_QUENCH:
		case ICMP_REDIRECT:
		case ICMP_TIME_EXCEEDED:
		case ICMP_PARAMETERPROB:
			return;
		default:
			break;
		}
	}

	if (!orig_iph->saddr_rn && !orig_iph->saddr_la)
		return;

	quote = min_t(unsigned int, orig_skb->len, orig_hlen + 8);

	nskb = alloc_skb(LL_MAX_HEADER + sizeof(struct iphdr) +
			 IPV8_MIN_HDR_LEN + sizeof(*ic) + quote,
			 GFP_ATOMIC);
	if (!nskb)
		return;

	skb_reserve(nskb, LL_MAX_HEADER + sizeof(struct iphdr));

	iph = skb_put(nskb, sizeof(*iph));
	memset(iph, 0, sizeof(*iph));
	iph->version_ihl = (IPV8_VERSION << 4) | IPV8_MIN_IHL;
	iph->tot_len = htons((u16)(sizeof(*iph) + sizeof(*ic) + quote));
	iph->id = orig_iph->id;
	iph->ttl = 64;
	iph->protocol = IPPROTO_ICMP;
	rcu_read_lock();
	if (type != ICMP_ECHOREPLY &&
	    ipv8_addr_pick_src(net, &srn, &sla,
			       orig_skb->dev ? orig_skb->dev->ifindex : -1)) {
		iph->saddr_rn = srn;
		iph->saddr_la = sla;
	} else {
		iph->saddr_rn = orig_iph->daddr_rn;
		iph->saddr_la = orig_iph->daddr_la;
	}
	rcu_read_unlock();
	iph->daddr_rn = orig_iph->saddr_rn;
	iph->daddr_la = orig_iph->saddr_la;
	iph->check = ipv8_hdr_calc_csum(iph, sizeof(*iph));

	ic = skb_put(nskb, sizeof(*ic));
	memset(ic, 0, sizeof(*ic));
	ic->type = type;
	ic->code = code;

	p = skb_put(nskb, quote);
	if (skb_copy_bits(orig_skb, 0, p, quote)) {
		kfree_skb(nskb);
		return;
	}

	ic->checksum = ip_compute_csum(ic, sizeof(*ic) + quote);

	atomic64_inc(&ipv8_net_stats(net)->tx_packets);
	atomic64_add(nskb->len, &ipv8_net_stats(net)->tx_bytes);

	ipv8_icmp_xmit(net, nskb, iph->daddr_rn, iph->daddr_la);
}

/*
 * ICMPv8 echo request handling.  Returns 0 when @skb was consumed, -ENOENT
 * otherwise (the caller keeps ownership of @skb in that case).
 */
int ipv8_icmp_rcv(struct net *net, struct sk_buff *skb,
		  const struct ipv8hdr *iph, unsigned int hlen)
{
	struct sk_buff *nskb;
	struct ipv8hdr *oiph;
	struct icmphdr *ic, *oic;
	unsigned int payload_len;
	char *p;

	if (iph->protocol != IPPROTO_ICMP)
		return -ENOENT;
	if (!pskb_may_pull(skb, hlen + sizeof(*ic)))
		return -ENOENT;

	iph = (const struct ipv8hdr *)skb->data;
	oic = (struct icmphdr *)(skb->data + hlen);
	if (oic->type != ICMP_ECHO)
		return -ENOENT;
	rcu_read_lock();
	if (!ipv8_addr_is_local(net, iph->daddr_rn, iph->daddr_la, -1)) {
		rcu_read_unlock();
		return -ENOENT;
	}
	rcu_read_unlock();

	if (skb_linearize(skb))
		return -ENOENT;
	iph = (const struct ipv8hdr *)skb->data;
	oic = (struct icmphdr *)(skb->data + hlen);
	if (ip_compute_csum(oic, skb->len - hlen))
		return -ENOENT;

	payload_len = skb->len - hlen - sizeof(*ic);

	nskb = alloc_skb(LL_MAX_HEADER + sizeof(struct iphdr) +
			 IPV8_MIN_HDR_LEN + sizeof(*ic) + payload_len,
			 GFP_ATOMIC);
	if (!nskb)
		return -ENOENT;

	skb_reserve(nskb, LL_MAX_HEADER + sizeof(struct iphdr));

	oiph = skb_put(nskb, sizeof(*oiph));
	memset(oiph, 0, sizeof(*oiph));
	oiph->version_ihl = (IPV8_VERSION << 4) | IPV8_MIN_IHL;
	oiph->tot_len = htons((u16)(sizeof(*oiph) + sizeof(*ic) + payload_len));
	oiph->id = iph->id;
	oiph->ttl = 64;
	oiph->protocol = IPPROTO_ICMP;
	oiph->saddr_rn = iph->daddr_rn;
	oiph->saddr_la = iph->daddr_la;
	oiph->daddr_rn = iph->saddr_rn;
	oiph->daddr_la = iph->saddr_la;
	oiph->check = ipv8_hdr_calc_csum(oiph, sizeof(*oiph));

	ic = skb_put(nskb, sizeof(*ic));
	memset(ic, 0, sizeof(*ic));
	ic->type = ICMP_ECHOREPLY;
	ic->code = 0;
	ic->un.echo.id = oic->un.echo.id;
	ic->un.echo.sequence = oic->un.echo.sequence;

	p = skb_put(nskb, payload_len);
	if (payload_len &&
	    skb_copy_bits(skb, hlen + sizeof(*ic), p, payload_len)) {
		kfree_skb(nskb);
		consume_skb(skb);
		return 0;
	}

	ic->checksum = ip_compute_csum(ic, sizeof(*ic) + payload_len);

	consume_skb(skb);

	atomic64_inc(&ipv8_net_stats(net)->tx_packets);
	atomic64_add(nskb->len, &ipv8_net_stats(net)->tx_bytes);

	ipv8_icmp_xmit(net, nskb, oiph->daddr_rn, oiph->daddr_la);
	return 0;
}
