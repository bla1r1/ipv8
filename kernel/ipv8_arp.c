// SPDX-License-Identifier: GPL-2.0
/* Dynamic ARP8 neighbor resolution and confirmed IPv4-only fallback (§7.4). */
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/skbuff.h>
#include <linux/netdevice.h>
#include <linux/if_arp.h>
#include <linux/if_ether.h>
#include <linux/inetdevice.h>
#include <linux/timer.h>
#include <linux/slab.h>
#include "ipv8_internal.h"

#define IPV8_ARP_PROBE_MS	200u
#define IPV8_ARP_QUEUE_MAX	4u

struct ipv8_arp_pending {
	struct list_head list;
	struct net *net;
	int oif;
	__be32 rn;
	__be32 la;
	struct sk_buff_head q;
	struct timer_list timer;
	u8 probes;
	bool v4_probing;
};

static LIST_HEAD(ipv8_arp_list);
static DEFINE_SPINLOCK(ipv8_arp_lock);

static int ipv8_arp_xmit_ll(struct net_device *out, struct sk_buff *skb,
			    const u8 lladdr[ETH_ALEN], bool v4_only)
{
	__be16 proto = htons(v4_only ? ETH_P_IP : ETH_P_IPV8);

	if (v4_only) {
		int err = ipv8_strip_shim_v4(skb);

		if (err) {
			kfree_skb(skb);
			return err;
		}
	}

	if (skb_cow_head(skb, LL_RESERVED_SPACE(out)) < 0) {
		kfree_skb(skb);
		return -ENOMEM;
	}

	skb->dev = out;
	skb->protocol = proto;
	skb_reset_network_header(skb);
	dev_hard_header(skb, out, ntohs(proto), lladdr, out->dev_addr, skb->len);
	return dev_queue_xmit(skb);
}

static void ipv8_arp8_send(struct net_device *dev, u16 op,
			   const u8 dst_mac[ETH_ALEN],
			   __be32 srn, __be32 sla,
			   const u8 tha[ETH_ALEN], __be32 trn, __be32 tla)
{
	size_t plen = sizeof(struct arphdr) + 2 * (ETH_ALEN + IPV8_ADDR_LEN);
	struct sk_buff *skb;
	struct arphdr *arp;
	u8 *p;

	skb = alloc_skb(LL_MAX_HEADER + plen, GFP_ATOMIC);
	if (!skb)
		return;

	skb_reserve(skb, LL_MAX_HEADER);
	arp = (struct arphdr *)skb_put(skb, plen);
	arp->ar_hrd = htons(ARPHRD_ETHER);
	arp->ar_pro = htons(ETH_P_IPV8);
	arp->ar_hln = ETH_ALEN;
	arp->ar_pln = IPV8_ADDR_LEN;
	arp->ar_op = htons(op);

	p = (u8 *)(arp + 1);
	memcpy(p, dev->dev_addr, ETH_ALEN);
	p += ETH_ALEN;
	memcpy(p, &srn, 4);
	p += 4;
	memcpy(p, &sla, 4);
	p += 4;
	memcpy(p, tha, ETH_ALEN);
	p += ETH_ALEN;
	memcpy(p, &trn, 4);
	p += 4;
	memcpy(p, &tla, 4);

	skb->dev = dev;
	skb->protocol = htons(ETH_P_ARP);
	skb_reset_network_header(skb);
	dev_hard_header(skb, dev, ETH_P_ARP, dst_mac, dev->dev_addr, skb->len);
	dev_queue_xmit(skb);
}

static void ipv8_arp_v4_send(struct net_device *dev, __be32 tla)
{
	size_t plen = sizeof(struct arphdr) + 2 * (ETH_ALEN + 4);
	struct sk_buff *skb;
	struct arphdr *arp;
	__be32 spa;
	u8 *p;

	spa = inet_select_addr(dev, tla, RT_SCOPE_LINK);
	if (!spa) {
		__be32 srn = 0;

		rcu_read_lock();
		ipv8_addr_pick_src(dev_net(dev), &srn, &spa, dev->ifindex);
		rcu_read_unlock();
	}

	skb = alloc_skb(LL_MAX_HEADER + plen, GFP_ATOMIC);
	if (!skb)
		return;

	skb_reserve(skb, LL_MAX_HEADER);
	arp = (struct arphdr *)skb_put(skb, plen);
	arp->ar_hrd = htons(ARPHRD_ETHER);
	arp->ar_pro = htons(ETH_P_IP);
	arp->ar_hln = ETH_ALEN;
	arp->ar_pln = 4;
	arp->ar_op = htons(ARPOP_REQUEST);

	p = (u8 *)(arp + 1);
	memcpy(p, dev->dev_addr, ETH_ALEN);
	p += ETH_ALEN;
	memcpy(p, &spa, 4);
	p += 4;
	memset(p, 0, ETH_ALEN);
	p += ETH_ALEN;
	memcpy(p, &tla, 4);

	skb->dev = dev;
	skb->protocol = htons(ETH_P_ARP);
	skb_reset_network_header(skb);
	dev_hard_header(skb, dev, ETH_P_ARP, dev->broadcast, dev->dev_addr,
			skb->len);
	dev_queue_xmit(skb);
}

static void ipv8_arp_send_probe(struct net *net, struct net_device *dev,
				int oif, __be32 rn, __be32 la, bool v4_probing)
{
	if (!v4_probing) {
		u8 zmac[ETH_ALEN] = { 0 };
		__be32 srn = 0, sla = 0;

		rcu_read_lock();
		ipv8_addr_pick_src(net, &srn, &sla, oif);
		rcu_read_unlock();
		ipv8_arp8_send(dev, ARPOP_REQUEST, dev->broadcast,
			       srn, sla, zmac, rn, la);
	} else {
		ipv8_arp_v4_send(dev, la);
	}
}

static void ipv8_arp_timer(struct timer_list *t)
{
	struct ipv8_arp_pending *p = ipv8_from_timer(p, t, timer);
	struct net_device *dev = NULL;
	struct net *net = NULL;
	int oif = 0;
	__be32 rn = 0, la = 0;
	bool v4_probing = false, drop_all = false;

	spin_lock_bh(&ipv8_arp_lock);
	if (list_empty(&p->list)) {
		spin_unlock_bh(&ipv8_arp_lock);
		return;
	}

	p->probes++;
	if (p->probes == 2) {
		/* No ARP8 reply: fall back to IPv4 ARP to test IPv4-only. */
		p->v4_probing = true;
	} else if (p->probes >= 4) {
		list_del_init(&p->list);
		drop_all = true;
	}

	if (!drop_all) {
		rcu_read_lock();
		dev = dev_get_by_index_rcu(p->net, p->oif);
		if (dev)
			dev_hold(dev);
		rcu_read_unlock();
		if (!dev) {
			list_del_init(&p->list);
			drop_all = true;
		} else {
			net = p->net;
			oif = p->oif;
			rn = p->rn;
			la = p->la;
			v4_probing = p->v4_probing;
			mod_timer(&p->timer,
				  jiffies + msecs_to_jiffies(IPV8_ARP_PROBE_MS));
		}
	}
	spin_unlock_bh(&ipv8_arp_lock);

	if (drop_all) {
		skb_queue_purge(&p->q);
		kfree(p);
		return;
	}

	ipv8_arp_send_probe(net, dev, oif, rn, la, v4_probing);
	dev_put(dev);
}

static void ipv8_arp_complete(struct net *net, __be32 rn, __be32 la, int oif,
			      const u8 lladdr[ETH_ALEN], bool v4_only)
{
	struct ipv8_arp_pending *p, *tmp, *found = NULL;
	struct net_device *dev;
	struct sk_buff *skb;
	u32 flags = v4_only ? IPV8_NEIGH_FLAG_V4_ONLY : 0;

	spin_lock_bh(&ipv8_arp_lock);
	list_for_each_entry_safe(p, tmp, &ipv8_arp_list, list) {
		if (!net_eq(p->net, net) || p->oif != oif || p->la != la)
			continue;
		if (v4_only ? !p->v4_probing :
		    (p->rn != rn && p->rn != htonl(0xffffffffu)))
			continue;
		list_del_init(&p->list);
		found = p;
		break;
	}
	spin_unlock_bh(&ipv8_arp_lock);

	if (v4_only && !found)
		return;

	ipv8_neigh_add(net, found ? found->rn : rn, la, oif, flags, lladdr);
	if (!v4_only && found && found->rn == htonl(0xffffffffu) &&
	    rn != htonl(0xffffffffu))
		ipv8_neigh_add(net, rn, la, oif, flags, lladdr);

	if (!found)
		return;

	timer_delete(&found->timer);

	dev = dev_get_by_index(net, oif);
	while ((skb = skb_dequeue(&found->q)) != NULL) {
		if (dev)
			ipv8_arp_xmit_ll(dev, skb, lladdr, v4_only);
		else
			kfree_skb(skb);
	}
	if (dev)
		dev_put(dev);
	kfree(found);
}

int ipv8_arp_resolve_xmit(struct net *net, struct net_device *out,
			  struct sk_buff *skb, __be32 daddr_rn,
			  __be32 daddr_la)
{
	struct ipv8_arp_pending *p, *cur;
	bool send_now = false;

	spin_lock_bh(&ipv8_arp_lock);
	list_for_each_entry(cur, &ipv8_arp_list, list) {
		if (net_eq(cur->net, net) && cur->oif == out->ifindex &&
		    cur->rn == daddr_rn && cur->la == daddr_la) {
			if (skb_queue_len(&cur->q) >= IPV8_ARP_QUEUE_MAX) {
				spin_unlock_bh(&ipv8_arp_lock);
				kfree_skb(skb);
				return -ENOBUFS;
			}
			skb_queue_tail(&cur->q, skb);
			spin_unlock_bh(&ipv8_arp_lock);
			return 0;
		}
	}

	p = kzalloc(sizeof(*p), GFP_ATOMIC);
	if (!p) {
		spin_unlock_bh(&ipv8_arp_lock);
		kfree_skb(skb);
		return -ENOMEM;
	}

	p->net = net;
	p->oif = out->ifindex;
	p->rn = daddr_rn;
	p->la = daddr_la;
	skb_queue_head_init(&p->q);
	skb_queue_tail(&p->q, skb);
	timer_setup(&p->timer, ipv8_arp_timer, 0);
	list_add_tail(&p->list, &ipv8_arp_list);
	mod_timer(&p->timer, jiffies + msecs_to_jiffies(IPV8_ARP_PROBE_MS));
	send_now = true;
	spin_unlock_bh(&ipv8_arp_lock);

	if (send_now)
		ipv8_arp_send_probe(net, out, out->ifindex, daddr_rn,
				    daddr_la, false);
	return 0;
}

static bool ipv8_arp_match_local(struct net *net, int ifindex, __be32 trn,
				 __be32 tla, __be32 *out_rn)
{
	bool match;

	if (trn != htonl(0xffffffffu)) {
		rcu_read_lock();
		match = ipv8_addr_is_local(net, trn, tla, ifindex) ||
			ipv8_addr_is_local(net, trn, tla, -1);
		rcu_read_unlock();
		if (match)
			*out_rn = trn;
		return match;
	}

	/* Broadcast RN 255.255.255.255: match any local RN with LA == tla. */
	rcu_read_lock();
	match = ipv8_addr_find_by_la(net, tla, ifindex, out_rn);
	rcu_read_unlock();
	return match;
}

static int ipv8_arp_rcv(struct sk_buff *skb, struct net_device *dev,
			struct packet_type *pt, struct net_device *orig_dev)
{
	struct arphdr *arp;
	struct net *net;
	u16 op;

	if (!dev || skb->pkt_type == PACKET_OTHERHOST)
		goto drop;

	net = dev_net(dev);
	if (!pskb_may_pull(skb, sizeof(*arp)))
		goto drop;

	arp = (struct arphdr *)skb->data;
	if (arp->ar_hrd != htons(ARPHRD_ETHER) || arp->ar_hln != ETH_ALEN)
		goto drop;

	op = ntohs(arp->ar_op);

	if (arp->ar_pro == htons(ETH_P_IPV8) && arp->ar_pln == IPV8_ADDR_LEN) {
		size_t need = sizeof(*arp) + 2 * (ETH_ALEN + IPV8_ADDR_LEN);
		const u8 *p, *sha;
		__be32 srn, sla, trn, tla, reply_rn = 0;

		if (!pskb_may_pull(skb, need))
			goto drop;
		p = skb->data + sizeof(*arp);
		sha = p;
		p += ETH_ALEN;
		memcpy(&srn, p, 4);
		p += 4;
		memcpy(&sla, p, 4);
		p += 4 + ETH_ALEN;
		memcpy(&trn, p, 4);
		p += 4;
		memcpy(&tla, p, 4);

		if (srn != htonl(0xffffffffu) && (srn || sla))
			ipv8_arp_complete(net, srn, sla, dev->ifindex, sha,
					  false);

		if (op == ARPOP_REQUEST &&
		    ipv8_arp_match_local(net, dev->ifindex, trn, tla,
					 &reply_rn))
			ipv8_arp8_send(dev, ARPOP_REPLY, sha,
				       reply_rn, tla, sha, srn, sla);
	} else if (arp->ar_pro == htons(ETH_P_IP) && arp->ar_pln == 4 &&
		   op == ARPOP_REPLY) {
		size_t need = sizeof(*arp) + 2 * (ETH_ALEN + 4);
		const u8 *p, *sha;
		__be32 spa;

		if (!pskb_may_pull(skb, need))
			goto drop;
		p = skb->data + sizeof(*arp);
		sha = p;
		p += ETH_ALEN;
		memcpy(&spa, p, 4);
		ipv8_arp_complete(net, 0, spa, dev->ifindex, sha, true);
	}

drop:
	kfree_skb(skb);
	return NET_RX_SUCCESS;
}

static struct packet_type ipv8_arp_packet_type = {
	.type	= cpu_to_be16(ETH_P_ARP),
	.func	= ipv8_arp_rcv,
};

static void ipv8_arp_flush_list(const struct net *net, int oif)
{
	struct ipv8_arp_pending *p, *tmp;
	LIST_HEAD(dead);

	spin_lock_bh(&ipv8_arp_lock);
	list_for_each_entry_safe(p, tmp, &ipv8_arp_list, list) {
		if (net && !net_eq(p->net, net))
			continue;
		if (oif > 0 && p->oif != oif)
			continue;
		list_move_tail(&p->list, &dead);
	}
	spin_unlock_bh(&ipv8_arp_lock);

	list_for_each_entry_safe(p, tmp, &dead, list) {
		list_del_init(&p->list);
		ipv8_timer_delete_sync(&p->timer);
		skb_queue_purge(&p->q);
		kfree(p);
	}
}

void ipv8_arp_flush_net(const struct net *net)
{
	ipv8_arp_flush_list(net, 0);
}

void ipv8_arp_flush_oif(const struct net *net, int oif)
{
	if (oif > 0)
		ipv8_arp_flush_list(net, oif);
}

int ipv8_arp_init(void)
{
	dev_add_pack(&ipv8_arp_packet_type);
	return 0;
}

void ipv8_arp_exit(void)
{
	dev_remove_pack(&ipv8_arp_packet_type);
	ipv8_arp_flush_list(NULL, 0);
}
