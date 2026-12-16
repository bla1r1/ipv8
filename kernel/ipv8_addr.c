// SPDX-License-Identifier: GPL-2.0
/* RCU-protected table of local IPv8 interface addresses. */
#include <linux/kernel.h>
#include <linux/slab.h>
#include <linux/rcupdate.h>
#include <linux/spinlock.h>
#include "ipv8_internal.h"

static LIST_HEAD(ipv8_addr_tbl);
static DEFINE_SPINLOCK(ipv8_addr_lock);
static unsigned int ipv8_addr_entries;

/*
 * Install a local address.  An existing entry for the same (rn, la, prefix_len,
 * ifindex) key is replaced in place: the old entry is unlinked from the RCU
 * list and freed after a grace period, so readers never observe two entries for
 * one key and the entry count stays unchanged.
 */
int ipv8_addr_add(const struct net *net, __be32 rn, __be32 la, u8 prefix_len,
		  int ifindex, u32 flags)
{
	struct ipv8_ifaddr *addr, *cur;
	unsigned long lock_flags;
	bool replaced = false;

	if (!net || prefix_len > IPV8_MAX_PREFIX_LEN)
		return -EINVAL;
	if (ifindex < 0)
		return -EINVAL;

	addr = kzalloc(sizeof(*addr), GFP_KERNEL);
	if (!addr)
		return -ENOMEM;

	addr->net = net;
	addr->rn = rn;
	addr->la = la;
	addr->prefix_len = prefix_len;
	addr->ifindex = ifindex;
	addr->flags = flags;

	spin_lock_irqsave(&ipv8_addr_lock, lock_flags);
	list_for_each_entry(cur, &ipv8_addr_tbl, list) {
		if (!net_eq(cur->net, net) || cur->rn != rn ||
		    cur->la != la || cur->prefix_len != prefix_len ||
		    cur->ifindex != ifindex)
			continue;
		list_del_rcu(&cur->list);
		kfree_rcu(cur, rcu);
		replaced = true;
		break;
	}
	if (!replaced)
		ipv8_addr_entries++;
	list_add_rcu(&addr->list, &ipv8_addr_tbl);
	spin_unlock_irqrestore(&ipv8_addr_lock, lock_flags);

	return 0;
}

int ipv8_addr_del(const struct net *net, __be32 rn, __be32 la, u8 prefix_len,
		  int ifindex)
{
	struct ipv8_ifaddr *addr;
	unsigned long lock_flags;
	int err = -ENOENT;

	if (!net)
		return -EINVAL;

	spin_lock_irqsave(&ipv8_addr_lock, lock_flags);
	list_for_each_entry(addr, &ipv8_addr_tbl, list) {
		if (!net_eq(addr->net, net) || addr->rn != rn ||
		    addr->la != la || addr->prefix_len != prefix_len ||
		    addr->ifindex != ifindex)
			continue;
		list_del_rcu(&addr->list);
		ipv8_addr_entries--;
		kfree_rcu(addr, rcu);
		err = 0;
		break;
	}
	spin_unlock_irqrestore(&ipv8_addr_lock, lock_flags);

	return err;
}

/*
 * Lockless membership test.  The caller must hold an RCU read-side critical
 * section; nothing is copied out, so the answer is only valid for that section.
 */
bool ipv8_addr_is_local(const struct net *net, __be32 rn, __be32 la,
			int ifindex)
{
	struct ipv8_ifaddr *addr;

	if (!net)
		return false;

	list_for_each_entry_rcu(addr, &ipv8_addr_tbl, list) {
		if (!net_eq(addr->net, net) || addr->rn != rn || addr->la != la)
			continue;
		if (ifindex >= 0 && addr->ifindex != ifindex)
			continue;
		return true;
	}

	return false;
}

unsigned int ipv8_addr_count(const struct net *net)
{
	struct ipv8_ifaddr *addr;
	unsigned int n = 0;

	if (!net)
		return 0;

	rcu_read_lock();
	list_for_each_entry_rcu(addr, &ipv8_addr_tbl, list) {
		if (net_eq(addr->net, net))
			n++;
	}
	rcu_read_unlock();

	return n;
}

bool ipv8_addr_pick_src(const struct net *net, __be32 *rn_out, __be32 *la_out,
			int ifindex)
{
	struct ipv8_ifaddr *addr;
	bool have_fallback = false;

	if (!net || !rn_out || !la_out)
		return false;

	list_for_each_entry_rcu(addr, &ipv8_addr_tbl, list) {
		if (!net_eq(addr->net, net))
			continue;
		if (ifindex >= 0 && addr->ifindex == ifindex) {
			*rn_out = addr->rn;
			*la_out = addr->la;
			return true;
		}
		if (!have_fallback) {
			have_fallback = true;
			*rn_out = addr->rn;
			*la_out = addr->la;
		}
	}

	return have_fallback;
}

bool ipv8_addr_find_by_la(const struct net *net, __be32 la, int ifindex,
			  __be32 *rn_out)
{
	struct ipv8_ifaddr *addr;
	bool found = false;

	if (!net || !rn_out)
		return false;

	list_for_each_entry_rcu(addr, &ipv8_addr_tbl, list) {
		if (!net_eq(addr->net, net) || addr->la != la)
			continue;
		if (ifindex >= 0 && addr->ifindex == ifindex) {
			*rn_out = addr->rn;
			return true;
		}
		if (!found) {
			found = true;
			*rn_out = addr->rn;
		}
	}

	return found;
}

int ipv8_addr_get_at(const struct net *net, unsigned int index,
		     struct ipv8_ifaddr *out)
{
	struct ipv8_ifaddr *addr;
	unsigned int i = 0;
	int err = -ENOENT;

	if (!net || !out)
		return -EINVAL;

	rcu_read_lock();
	list_for_each_entry_rcu(addr, &ipv8_addr_tbl, list) {
		if (!net_eq(addr->net, net))
			continue;
		if (i == index) {
			*out = *addr;
			err = 0;
			break;
		}
		i++;
	}
	rcu_read_unlock();

	return err;
}

void ipv8_addr_flush_net(const struct net *net)
{
	struct ipv8_ifaddr *addr, *tmp;
	unsigned long lock_flags;
	bool removed = false;

	if (!net)
		return;

	spin_lock_irqsave(&ipv8_addr_lock, lock_flags);
	list_for_each_entry_safe(addr, tmp, &ipv8_addr_tbl, list) {
		if (!net_eq(addr->net, net))
			continue;
		list_del_rcu(&addr->list);
		ipv8_addr_entries--;
		kfree_rcu(addr, rcu);
		removed = true;
	}
	spin_unlock_irqrestore(&ipv8_addr_lock, lock_flags);

	if (removed)
		rcu_barrier();
}

void ipv8_addr_flush_oif(const struct net *net, int oif)
{
	struct ipv8_ifaddr *addr, *tmp;
	unsigned long lock_flags;

	if (!net || oif <= 0)
		return;

	spin_lock_irqsave(&ipv8_addr_lock, lock_flags);
	list_for_each_entry_safe(addr, tmp, &ipv8_addr_tbl, list) {
		if (!net_eq(addr->net, net) || addr->ifindex != oif)
			continue;
		list_del_rcu(&addr->list);
		ipv8_addr_entries--;
		kfree_rcu(addr, rcu);
	}
	spin_unlock_irqrestore(&ipv8_addr_lock, lock_flags);
}

void ipv8_addr_flush(void)
{
	struct ipv8_ifaddr *addr, *tmp;
	unsigned long lock_flags;

	spin_lock_irqsave(&ipv8_addr_lock, lock_flags);
	list_for_each_entry_safe(addr, tmp, &ipv8_addr_tbl, list) {
		list_del_rcu(&addr->list);
		kfree_rcu(addr, rcu);
	}
	ipv8_addr_entries = 0;
	spin_unlock_irqrestore(&ipv8_addr_lock, lock_flags);

	rcu_barrier();
}

int ipv8_addr_init(void)
{
	INIT_LIST_HEAD(&ipv8_addr_tbl);
	ipv8_addr_entries = 0;
	spin_lock_init(&ipv8_addr_lock);
	return 0;
}

void ipv8_addr_exit(void)
{
	ipv8_addr_flush();
}
