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

int ipv8_fib_add(__be32 rn, __be32 la, u8 prefix_len, u8 fwd_mode,
		 int oif, __be32 gw_la)
{
	struct ipv8_route *rt, *cur;
	unsigned long flags;
	int err = 0;

	if (prefix_len > IPV8_MAX_PREFIX_LEN)
		return -EINVAL;
	if (fwd_mode != IPV8_FWD_NATIVE && fwd_mode != IPV8_FWD_VRF)
		return -EINVAL;

	rt = kzalloc(sizeof(*rt), GFP_KERNEL);
	if (!rt)
		return -ENOMEM;

	rt->rn = rn;
	rt->la = la;
	rt->prefix_len = prefix_len;
	rt->fwd_mode = fwd_mode;
	rt->oif = oif;
	rt->gw_la = gw_la;

	spin_lock_irqsave(&ipv8_fib_lock, flags);
	list_for_each_entry(cur, &ipv8_fib, list) {
		if (cur->rn == rn && cur->la == la &&
		    cur->prefix_len == prefix_len) {
			err = -EEXIST;
			break;
		}
	}
	if (!err) {
		list_add_rcu(&rt->list, &ipv8_fib);
		ipv8_fib_routes++;
	}
	spin_unlock_irqrestore(&ipv8_fib_lock, flags);

	if (err)
		kfree(rt);

	return err;
}

int ipv8_fib_del(__be32 rn, __be32 la, u8 prefix_len)
{
	struct ipv8_route *rt, *tmp;
	LIST_HEAD(removed);
	unsigned long flags;
	int err = -ENOENT;

	spin_lock_irqsave(&ipv8_fib_lock, flags);
	list_for_each_entry_safe(rt, tmp, &ipv8_fib, list) {
		if (rt->rn == rn && rt->la == la && rt->prefix_len == prefix_len) {
			list_del_init(&rt->list);
			list_add(&rt->list, &removed);
			ipv8_fib_routes--;
			err = 0;
			break;
		}
	}
	spin_unlock_irqrestore(&ipv8_fib_lock, flags);

	list_for_each_entry_safe(rt, tmp, &removed, list) {
		list_del_init(&rt->list);
		kfree_rcu(rt, rcu);
	}

	return err;
}

struct ipv8_route *ipv8_fib_lookup(__be32 rn, __be32 la)
{
	struct ipv8_route *rt, *best = NULL;

	rcu_read_lock();
	list_for_each_entry_rcu(rt, &ipv8_fib, list) {
		if (rt->rn != rn)
			continue;
		if (!ipv8_la_match(rt->la, la, rt->prefix_len))
			continue;
		if (!best || rt->prefix_len > best->prefix_len)
			best = rt;
	}
	rcu_read_unlock();

	return best;
}

unsigned int ipv8_fib_count(void)
{
	unsigned int n;

	rcu_read_lock();
	n = READ_ONCE(ipv8_fib_routes);
	rcu_read_unlock();

	return n;
}

void ipv8_fib_flush(void)
{
	struct ipv8_route *rt, *tmp;
	LIST_HEAD(removed);
	unsigned long flags;

	spin_lock_irqsave(&ipv8_fib_lock, flags);
	list_for_each_entry_safe(rt, tmp, &ipv8_fib, list) {
		list_del_init(&rt->list);
		list_add(&rt->list, &removed);
	}
	ipv8_fib_routes = 0;
	spin_unlock_irqrestore(&ipv8_fib_lock, flags);

	list_for_each_entry_safe(rt, tmp, &removed, list) {
		list_del_init(&rt->list);
		kfree_rcu(rt, rcu);
	}
}
