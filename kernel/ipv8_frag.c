// SPDX-License-Identifier: GPL-2.0
/* Inner IPv4 fragment reassembly for local IPv8 delivery. */
#include <linux/kernel.h>
#include <linux/slab.h>
#include <linux/skbuff.h>
#include <linux/ip.h>
#include <linux/jiffies.h>
#include <net/ip.h>
#include "ipv8_internal.h"

#define IPV8_FRAG_MAX_QUEUES	32u
#define IPV8_FRAG_TIMEOUT	(15u * HZ)

struct ipv8_frag_cb {
	u32 off;
	u32 len;
};

#define IPV8_FRAG_CB(s) ((struct ipv8_frag_cb *)(s)->cb)

struct ipv8_frag_queue {
	struct list_head list;
	const struct net *net;
	__be32 srn, sla, drn, dla;
	__be16 id;
	u8 proto;
	bool have_hdr;
	bool have_last;
	u32 total_len;
	struct ipv8_shim hdr_shim;
	struct iphdr hdr_ip4;
	struct sk_buff_head frags;
	unsigned long expires;
};

static LIST_HEAD(ipv8_frag_list);
static DEFINE_SPINLOCK(ipv8_frag_lock);
static unsigned int ipv8_frag_queues;

static void ipv8_frag_free_queue(struct ipv8_frag_queue *fq)
{
	skb_queue_purge(&fq->frags);
	kfree(fq);
}

static void ipv8_frag_evict_locked(void)
{
	struct ipv8_frag_queue *fq, *tmp;

	list_for_each_entry_safe(fq, tmp, &ipv8_frag_list, list) {
		if (time_after(jiffies, fq->expires) ||
		    ipv8_frag_queues >= IPV8_FRAG_MAX_QUEUES) {
			list_del(&fq->list);
			ipv8_frag_queues--;
			ipv8_frag_free_queue(fq);
		}
	}
}

static struct sk_buff *ipv8_frag_build(struct ipv8_frag_queue *fq,
				       struct net_device *dev)
{
	struct sk_buff *rskb, *fskb;
	struct iphdr *ip4;
	u32 cur = 0;

	if (!fq->have_hdr || !fq->have_last ||
	    fq->total_len > 0xFFFFu - IPV8_MIN_IP4_LEN)
		return NULL;

	skb_queue_walk(&fq->frags, fskb) {
		u32 off = IPV8_FRAG_CB(fskb)->off;
		u32 len = IPV8_FRAG_CB(fskb)->len;

		if (off > cur)
			return NULL;
		if (off + len > cur)
			cur = off + len;
	}
	if (cur < fq->total_len)
		return NULL;

	rskb = alloc_skb(LL_MAX_HEADER + IPV8_MIN_HDR_LEN + fq->total_len,
			 GFP_ATOMIC);
	if (!rskb)
		return NULL;

	skb_reserve(rskb, LL_MAX_HEADER);
	rskb->dev = dev;
	rskb->protocol = htons(ETH_P_IPV8);
	rskb->pkt_type = PACKET_HOST;
	skb_reset_network_header(rskb);

	memcpy(skb_put(rskb, IPV8_SHIM_LEN), &fq->hdr_shim, IPV8_SHIM_LEN);
	ip4 = (struct iphdr *)skb_put(rskb, IPV8_MIN_IP4_LEN);
	memcpy(ip4, &fq->hdr_ip4, IPV8_MIN_IP4_LEN);
	ip4->ihl = 5;
	ip4->frag_off = 0;
	ip4->tot_len = htons((u16)(IPV8_MIN_IP4_LEN + fq->total_len));
	ip_send_check(ip4);

	skb_put(rskb, fq->total_len);
	skb_queue_walk(&fq->frags, fskb) {
		u32 off = IPV8_FRAG_CB(fskb)->off;
		u32 len = IPV8_FRAG_CB(fskb)->len;

		if (off + len <= fq->total_len &&
		    skb_copy_bits(fskb, 0,
				  rskb->data + IPV8_MIN_HDR_LEN + off, len)) {
			kfree_skb(rskb);
			return NULL;
		}
	}

	return rskb;
}

/*
 * Consume fragment @skb.  Returns a complete reassembled skb when all
 * fragments have arrived, or NULL while waiting (or on error).
 */
struct sk_buff *ipv8_frag_reassemble(const struct net *net, struct sk_buff *skb)
{
	const struct ipv8_shim *shim = ipv8_shim_hdr(skb);
	const struct iphdr *ip4 = ipv8_inner_ip4(skb);
	struct net_device *dev = skb->dev;
	unsigned int hlen = IPV8_SHIM_LEN + ip4->ihl * 4;
	u32 off = (u32)(ntohs(ip4->frag_off) & IP_OFFSET) << 3;
	bool mf = (ip4->frag_off & htons(IP_MF)) != 0;
	u32 plen = skb->len - hlen;
	struct ipv8_frag_queue *fq = NULL, *cur;
	struct sk_buff *pos, *rskb = NULL;

	if (!plen || off + plen > 0xFFFFu - IPV8_MIN_IP4_LEN) {
		kfree_skb(skb);
		return NULL;
	}

	spin_lock_bh(&ipv8_frag_lock);
	ipv8_frag_evict_locked();

	list_for_each_entry(cur, &ipv8_frag_list, list) {
		if (net_eq(cur->net, net) &&
		    cur->srn == shim->saddr_rn && cur->sla == ip4->saddr &&
		    cur->drn == shim->daddr_rn && cur->dla == ip4->daddr &&
		    cur->id == ip4->id && cur->proto == ip4->protocol) {
			fq = cur;
			break;
		}
	}

	if (!fq) {
		fq = kzalloc(sizeof(*fq), GFP_ATOMIC);
		if (!fq) {
			spin_unlock_bh(&ipv8_frag_lock);
			kfree_skb(skb);
			return NULL;
		}
		fq->net = net;
		fq->srn = shim->saddr_rn;
		fq->sla = ip4->saddr;
		fq->drn = shim->daddr_rn;
		fq->dla = ip4->daddr;
		fq->id = ip4->id;
		fq->proto = ip4->protocol;
		fq->expires = jiffies + IPV8_FRAG_TIMEOUT;
		skb_queue_head_init(&fq->frags);
		list_add_tail(&fq->list, &ipv8_frag_list);
		ipv8_frag_queues++;
	}

	if (off == 0 && !fq->have_hdr) {
		fq->hdr_shim = *shim;
		fq->hdr_ip4 = *ip4;
		fq->have_hdr = true;
	}
	if (!mf) {
		fq->have_last = true;
		fq->total_len = off + plen;
	}

	skb_pull(skb, hlen);
	IPV8_FRAG_CB(skb)->off = off;
	IPV8_FRAG_CB(skb)->len = plen;

	skb_queue_walk(&fq->frags, pos) {
		if (IPV8_FRAG_CB(pos)->off == off) {
			spin_unlock_bh(&ipv8_frag_lock);
			kfree_skb(skb);
			return NULL;
		}
		if (IPV8_FRAG_CB(pos)->off > off) {
			__skb_queue_before(&fq->frags, pos, skb);
			skb = NULL;
			break;
		}
	}
	if (skb)
		skb_queue_tail(&fq->frags, skb);

	rskb = ipv8_frag_build(fq, dev);
	if (rskb) {
		list_del(&fq->list);
		ipv8_frag_queues--;
		ipv8_frag_free_queue(fq);
	}
	spin_unlock_bh(&ipv8_frag_lock);

	return rskb;
}

void ipv8_frag_flush_net(const struct net *net)
{
	struct ipv8_frag_queue *fq, *tmp;

	spin_lock_bh(&ipv8_frag_lock);
	list_for_each_entry_safe(fq, tmp, &ipv8_frag_list, list) {
		if (net && !net_eq(fq->net, net))
			continue;
		list_del(&fq->list);
		ipv8_frag_queues--;
		ipv8_frag_free_queue(fq);
	}
	spin_unlock_bh(&ipv8_frag_lock);
}
