// SPDX-License-Identifier: GPL-2.0
/* RCU-protected forwarding information base for IPv8. */
#include <linux/kernel.h>
#include <linux/slab.h>
#include <linux/rcupdate.h>
#include <linux/spinlock.h>
#include "ipv8_internal.h"

static LIST_HEAD(ipv8_fib);
static DEFINE_SPINLOCK(ipv8_fib_lock);
static unsigned int ipv8_fib_routes;

static __be32 ipv8_la_mask(u8 prefix_len)
{
	u32 host;

	if (prefix_len >= 32)
		host = 0xFFFFFFFFu;
	else if (prefix_len == 0)
		host = 0;
	else
		host = 0xFFFFFFFFu << (32 - prefix_len);

	return htonl(host);
}

static bool ipv8_la_match(__be32 a, __be32 b, u8 prefix_len)
{
	return (a & ipv8_la_mask(prefix_len)) == (b & ipv8_la_mask(prefix_len));
}

static bool ipv8_rn_mask_valid(__be32 rn, __be32 rn_mask)
{
	u32 m = ntohl(rn_mask);
	int shift;

	if (m == 0xffffffffu)
		return true;
	if ((m >> 24) != 0xffu)
		return false;
	if (!ipv8_rn_allows_wildcard(rn))
		return false;
	for (shift = 0; shift < 24; shift += 8) {
		u8 oct = (u8)((m >> shift) & 0xffu);

		if (oct != 0xffu && oct != 0x00u)
			return false;
	}
	return true;
}

static unsigned int ipv8_rn_specificity(__be32 rn_mask)
{
	u32 m = ntohl(rn_mask);
	unsigned int spec = 0;
	int shift;

	for (shift = 0; shift < 32; shift += 8) {
		if (((m >> shift) & 0xffu) == 0xffu)
			spec++;
	}
	return spec;
}

int ipv8_fib_add(const struct net *net, __be32 rn, __be32 rn_mask, __be32 la,
		 u8 prefix_len, u8 fwd_mode, u32 flags, int oif,
		 __be32 gw_la, __be32 tunnel_v4_dst)
{
	struct ipv8_route *rt, *cur;
	unsigned long irq_flags;
	int err = 0;

	if (!net || prefix_len > IPV8_MAX_PREFIX_LEN)
		return -EINVAL;
	if (fwd_mode != IPV8_FWD_NATIVE && fwd_mode != IPV8_FWD_VRF)
		return -EINVAL;
	if (flags & ~IPV8_ROUTE_F_ISOLATED)
		return -EINVAL;
	if (ipv8_rn_is_drop(rn))
		return -EINVAL;

	if (!rn_mask)
		rn_mask = htonl(0xffffffffu);
	if (!ipv8_rn_mask_valid(rn, rn_mask))
		return -EINVAL;

	if (ipv8_rn_is_isolated_space(rn))
		flags |= IPV8_ROUTE_F_ISOLATED;

	rn &= rn_mask;
	la &= ipv8_la_mask(prefix_len);

	rt = kzalloc(sizeof(*rt), GFP_KERNEL);
	if (!rt)
		return -ENOMEM;

	rt->net = net;
	rt->rn = rn;
	rt->rn_mask = rn_mask;
	rt->la = la;
	rt->prefix_len = prefix_len;
	rt->fwd_mode = fwd_mode;
	rt->flags = flags;
	rt->oif = oif;
	rt->gw_la = gw_la;
	rt->tunnel_v4_dst = tunnel_v4_dst;

	spin_lock_irqsave(&ipv8_fib_lock, irq_flags);
	list_for_each_entry(cur, &ipv8_fib, list) {
		if (net_eq(cur->net, net) && cur->rn == rn &&
		    cur->rn_mask == rn_mask && cur->la == la &&
		    cur->prefix_len == prefix_len) {
			err = -EEXIST;
			break;
		}
	}
	if (!err) {
		list_add_rcu(&rt->list, &ipv8_fib);
		ipv8_fib_routes++;
	}
	spin_unlock_irqrestore(&ipv8_fib_lock, irq_flags);

	if (err)
		kfree(rt);

	return err;
}

int ipv8_fib_del(const struct net *net, __be32 rn, __be32 rn_mask, __be32 la,
		 u8 prefix_len)
{
	struct ipv8_route *rt;
	unsigned long flags;
	int err = -ENOENT;

	if (!rn_mask)
		rn_mask = htonl(0xffffffffu);
	rn &= rn_mask;
	la &= ipv8_la_mask(prefix_len);

	spin_lock_irqsave(&ipv8_fib_lock, flags);
	list_for_each_entry(rt, &ipv8_fib, list) {
		if (net_eq(rt->net, net) && rt->rn == rn &&
		    rt->rn_mask == rn_mask && rt->la == la &&
		    rt->prefix_len == prefix_len) {
			list_del_rcu(&rt->list);
			ipv8_fib_routes--;
			kfree_rcu(rt, rcu);
			err = 0;
			break;
		}
	}
	spin_unlock_irqrestore(&ipv8_fib_lock, flags);

	return err;
}

/* Caller must hold rcu_read_lock(). */
struct ipv8_route *ipv8_fib_lookup(const struct net *net, __be32 rn, __be32 la)
{
	struct ipv8_route *rt, *best = NULL, *master_best = NULL;
	unsigned int best_spec = 0;
	bool isolated;

	if (!net || ipv8_rn_is_drop(rn))
		return NULL;

	isolated = ipv8_rn_is_isolated_space(rn);

	list_for_each_entry_rcu(rt, &ipv8_fib, list) {
		unsigned int spec;

		if (!net_eq(rt->net, net))
			continue;

		if (rt->rn == 0 && rt->rn_mask == htonl(0xffffffffu)) {
			if (ipv8_la_match(rt->la, la, rt->prefix_len) &&
			    (!master_best ||
			     rt->prefix_len > master_best->prefix_len))
				master_best = rt;
			continue;
		}

		if (rn == 0 || (rn & rt->rn_mask) != rt->rn)
			continue;

		if (rt->flags & IPV8_ROUTE_F_ISOLATED)
			isolated = true;

		if (!ipv8_la_match(rt->la, la, rt->prefix_len))
			continue;

		spec = ipv8_rn_specificity(rt->rn_mask);
		if (!best || spec > best_spec ||
		    (spec == best_spec && rt->prefix_len > best->prefix_len)) {
			best = rt;
			best_spec = spec;
		}
	}

	if (best)
		return best;

	/*
	 * Section 7.7: 222.x (Scoped), 201.x (Route Connect), and explicitly
	 * isolated per-RN tables never leak into the master default route.
	 */
	if (isolated)
		return NULL;

	return master_best;
}

unsigned int ipv8_fib_count(const struct net *net)
{
	struct ipv8_route *rt;
	unsigned int n = 0;

	rcu_read_lock();
	list_for_each_entry_rcu(rt, &ipv8_fib, list) {
		if (net_eq(rt->net, net))
			n++;
	}
	rcu_read_unlock();

	return n;
}

/*
 * True when some FIB route tunnels towards @peer_v4.  Used by the decapsulation
 * path to reject 8-in-4 packets from IPv4 sources this host never peers with.
 */
bool ipv8_fib_has_tunnel_peer(const struct net *net, __be32 peer_v4)
{
	struct ipv8_route *rt;
	bool found = false;

	if (!net || !peer_v4)
		return false;

	rcu_read_lock();
	list_for_each_entry_rcu(rt, &ipv8_fib, list) {
		if (net_eq(rt->net, net) && rt->tunnel_v4_dst == peer_v4) {
			found = true;
			break;
		}
	}
	rcu_read_unlock();

	return found;
}

int ipv8_fib_get_at(const struct net *net, unsigned int index,
		    struct ipv8_route *out)
{
	struct ipv8_route *rt;
	unsigned int i = 0;
	int err = -ENOENT;

	if (!net || !out)
		return -EINVAL;

	rcu_read_lock();
	list_for_each_entry_rcu(rt, &ipv8_fib, list) {
		if (!net_eq(rt->net, net))
			continue;
		if (i == index) {
			*out = *rt;
			err = 0;
			break;
		}
		i++;
	}
	rcu_read_unlock();

	return err;
}

void ipv8_fib_flush_net(const struct net *net)
{
	struct ipv8_route *rt, *tmp;
	unsigned long flags;
	bool removed = false;

	if (!net)
		return;

	spin_lock_irqsave(&ipv8_fib_lock, flags);
	list_for_each_entry_safe(rt, tmp, &ipv8_fib, list) {
		if (!net_eq(rt->net, net))
			continue;
		list_del_rcu(&rt->list);
		ipv8_fib_routes--;
		kfree_rcu(rt, rcu);
		removed = true;
	}
	spin_unlock_irqrestore(&ipv8_fib_lock, flags);

	if (removed)
		rcu_barrier();
}

void ipv8_fib_flush_oif(const struct net *net, int oif)
{
	struct ipv8_route *rt, *tmp;
	unsigned long flags;

	if (!net || oif <= 0)
		return;

	spin_lock_irqsave(&ipv8_fib_lock, flags);
	list_for_each_entry_safe(rt, tmp, &ipv8_fib, list) {
		if (!net_eq(rt->net, net) || rt->oif != oif)
			continue;
		list_del_rcu(&rt->list);
		ipv8_fib_routes--;
		kfree_rcu(rt, rcu);
	}
	spin_unlock_irqrestore(&ipv8_fib_lock, flags);
}

void ipv8_fib_flush(void)
{
	struct ipv8_route *rt, *tmp;
	unsigned long flags;

	spin_lock_irqsave(&ipv8_fib_lock, flags);
	list_for_each_entry_safe(rt, tmp, &ipv8_fib, list) {
		list_del_rcu(&rt->list);
		kfree_rcu(rt, rcu);
	}
	ipv8_fib_routes = 0;
	spin_unlock_irqrestore(&ipv8_fib_lock, flags);

	rcu_barrier();
}
