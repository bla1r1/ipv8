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
		__be32 nh_rn = (nexthop_la != daddr_la) ?
			htonl(0xffffffffu) : daddr_rn;

		ipv8_dev_xmit_oif(net, nskb, oif, nh_rn, nexthop_la, false);
		return;
	}

	kfree_skb(nskb);
}

/*
 * Build an ICMPv8 error message quoting the original packet (header plus up to
 * 8 bytes of payload, as RFC 792 prescribes) and send it back to the source.
 */
static DEFINE_RATELIMIT_STATE(ipv8_icmp_rl, HZ, 20);

static void ipv8_icmp_send_error_mtu(struct net *net, struct sk_buff *orig_skb,
				     const struct ipv8_shim *orig_shim,
				     const struct iphdr *orig_ip4,
				     unsigned int orig_hlen, u8 type, u8 code,
				     __be16 mtu_be)
{
	struct sk_buff *nskb;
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
	if (orig_ip4->protocol == IPPROTO_ICMP) {
		const struct icmphdr *oic;

		if (!pskb_may_pull(orig_skb, orig_hlen + sizeof(*oic)))
			return;
		/* pskb_may_pull() may have reallocated skb->head. */
		orig_shim = ipv8_shim_hdr(orig_skb);
		orig_ip4 = ipv8_inner_ip4(orig_skb);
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

	if (!orig_shim->saddr_rn && !orig_ip4->saddr)
		return;

	quote = min_t(unsigned int, orig_skb->len, orig_hlen + 8);

	nskb = alloc_skb(LL_MAX_HEADER + sizeof(struct iphdr) +
			 IPV8_MIN_HDR_LEN + sizeof(*ic) + quote,
			 GFP_ATOMIC);
	if (!nskb)
		return;

	skb_reserve(nskb, LL_MAX_HEADER + sizeof(struct iphdr));

	rcu_read_lock();
	if (type == ICMP_ECHOREPLY ||
	    !ipv8_addr_pick_src(net, &srn, &sla,
				orig_skb->dev ? orig_skb->dev->ifindex : -1)) {
		srn = orig_shim->daddr_rn;
		sla = orig_ip4->daddr;
	}
	rcu_read_unlock();

	ipv8_build_hdr(skb_put(nskb, IPV8_MIN_HDR_LEN),
		       srn, sla, orig_shim->saddr_rn, orig_ip4->saddr,
		       64, IPPROTO_ICMP, orig_ip4->id,
		       (u16)(IPV8_MIN_IP4_LEN + sizeof(*ic) + quote));

	ic = skb_put(nskb, sizeof(*ic));
	memset(ic, 0, sizeof(*ic));
	ic->type = type;
	ic->code = code;
	if (type == ICMP_DEST_UNREACH && code == ICMP_FRAG_NEEDED)
		ic->un.frag.mtu = mtu_be;

	p = skb_put(nskb, quote);
	if (skb_copy_bits(orig_skb, 0, p, quote)) {
		kfree_skb(nskb);
		return;
	}

	ic->checksum = ip_compute_csum(ic, sizeof(*ic) + quote);

	atomic64_inc(&ipv8_net_stats(net)->tx_packets);
	atomic64_add(nskb->len, &ipv8_net_stats(net)->tx_bytes);

	ipv8_icmp_xmit(net, nskb, orig_shim->saddr_rn, orig_ip4->saddr);
}

void ipv8_icmp_send_error(struct net *net, struct sk_buff *orig_skb,
			  const struct ipv8_shim *orig_shim,
			  const struct iphdr *orig_ip4,
			  unsigned int orig_hlen, u8 type, u8 code)
{
	ipv8_icmp_send_error_mtu(net, orig_skb, orig_shim, orig_ip4,
				 orig_hlen, type, code, 0);
}

void ipv8_icmp_send_frag_needed(struct net *net, struct sk_buff *orig_skb,
				__be16 mtu_be)
{
	const struct ipv8_shim *shim;
	const struct iphdr *ip4;
	unsigned int hlen;

	if (!pskb_may_pull(orig_skb, IPV8_MIN_HDR_LEN))
		return;
	shim = ipv8_shim_hdr(orig_skb);
	ip4 = ipv8_inner_ip4(orig_skb);
	if (ip4->version != 4 || ip4->ihl < 5)
		return;
	hlen = IPV8_SHIM_LEN + ip4->ihl * 4;
	if (!pskb_may_pull(orig_skb, hlen))
		return;
	shim = ipv8_shim_hdr(orig_skb);
	ip4 = ipv8_inner_ip4(orig_skb);
	ipv8_icmp_send_error_mtu(net, orig_skb, shim, ip4, hlen,
				 ICMP_DEST_UNREACH, ICMP_FRAG_NEEDED, mtu_be);
}

/*
 * ICMPv8 echo request handling.  Returns 0 when @skb was consumed, -ENOENT
 * otherwise (the caller keeps ownership of @skb in that case).
 */
int ipv8_icmp_rcv(struct net *net, struct sk_buff *skb,
		  const struct ipv8_shim *shim, const struct iphdr *ip4,
		  unsigned int hlen)
{
	struct sk_buff *nskb;
	struct icmphdr *ic, *oic;
	unsigned int payload_len;
	__be32 saddr_rn, daddr_rn, saddr_la, daddr_la;
	__be16 id;
	char *p;

	if (ip4->protocol != IPPROTO_ICMP)
		return -ENOENT;
	if (!pskb_may_pull(skb, hlen + sizeof(*ic)))
		return -ENOENT;

	shim = ipv8_shim_hdr(skb);
	ip4 = ipv8_inner_ip4(skb);
	oic = (struct icmphdr *)(skb->data + hlen);
	if (oic->type == ICMP_DEST_UNREACH && oic->code == ICMP_FRAG_NEEDED) {
		unsigned int qoff = hlen + sizeof(*oic);

		if (pskb_may_pull(skb, qoff + IPV8_MIN_HDR_LEN + 4)) {
			const struct ipv8_shim *qs =
				(const struct ipv8_shim *)(skb->data + qoff);
			const struct iphdr *qip =
				(const struct iphdr *)(skb->data + qoff +
						       IPV8_SHIM_LEN);
			unsigned int qhlen = qoff + IPV8_SHIM_LEN +
					     qip->ihl * 4;

			if (qip->version == 4 && qip->ihl >= 5 &&
			    qip->protocol == IPPROTO_TCP &&
			    pskb_may_pull(skb, qhlen + 4)) {
				const __be16 *ports =
					(const __be16 *)(skb->data + qhlen);
				u16 mtu = ntohs(((const struct icmphdr *)
						 (skb->data + hlen))->un.frag.mtu);

				ipv8_tcp_pmtu_update(net, qs->daddr_rn,
						     qip->daddr, ports[1],
						     qs->saddr_rn, qip->saddr,
						     ports[0], mtu);
			}
		}
		return -ENOENT;
	}
	if (oic->type != ICMP_ECHO)
		return -ENOENT;
	rcu_read_lock();
	if (!ipv8_addr_is_local(net, shim->daddr_rn, ip4->daddr, -1)) {
		rcu_read_unlock();
		return -ENOENT;
	}
	rcu_read_unlock();

	if (skb_linearize(skb))
		return -ENOENT;
	shim = ipv8_shim_hdr(skb);
	ip4 = ipv8_inner_ip4(skb);
	oic = (struct icmphdr *)(skb->data + hlen);
	if (ip_compute_csum(oic, skb->len - hlen))
		return -ENOENT;

	payload_len = skb->len - hlen - sizeof(*ic);
	saddr_rn = shim->daddr_rn;
	saddr_la = ip4->daddr;
	daddr_rn = shim->saddr_rn;
	daddr_la = ip4->saddr;
	id = ip4->id;

	nskb = alloc_skb(LL_MAX_HEADER + sizeof(struct iphdr) +
			 IPV8_MIN_HDR_LEN + sizeof(*ic) + payload_len,
			 GFP_ATOMIC);
	if (!nskb)
		return -ENOENT;

	skb_reserve(nskb, LL_MAX_HEADER + sizeof(struct iphdr));

	ipv8_build_hdr(skb_put(nskb, IPV8_MIN_HDR_LEN),
		       saddr_rn, saddr_la, daddr_rn, daddr_la,
		       64, IPPROTO_ICMP, id,
		       (u16)(IPV8_MIN_IP4_LEN + sizeof(*ic) + payload_len));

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

	ipv8_icmp_xmit(net, nskb, daddr_rn, daddr_la);
	return 0;
}
