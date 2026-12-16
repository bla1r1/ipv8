// SPDX-License-Identifier: GPL-2.0
/* RCU-protected neighbor cache for IPv8: (rn, la, oif) -> link-layer address. */
#include <linux/kernel.h>
#include <linux/slab.h>
#include <linux/rcupdate.h>
#include <linux/spinlock.h>
#include <linux/if_ether.h>
#include "ipv8_internal.h"

static LIST_HEAD(ipv8_neigh_tbl);
static DEFINE_SPINLOCK(ipv8_neigh_lock);
static unsigned int ipv8_neigh_entries;

static bool ipv8_lladdr_is_zero(const u8 lladdr[ETH_ALEN])
{
	int i;

	for (i = 0; i < ETH_ALEN; i++) {
		if (lladdr[i])
			return false;
	}
	return true;
}

/*
 * Install a neighbor entry.  An existing entry for the same (rn, la, oif) key
 * is replaced in place: the old entry is unlinked from the RCU list and freed
 * after a grace period, so readers never observe two entries for one key.
 */
int ipv8_neigh_add(const struct net *net, __be32 rn, __be32 la, int oif,
		   u32 flags, const u8 lladdr[ETH_ALEN])
{
	struct ipv8_neigh *neigh, *cur;
	unsigned long lock_flags;
	bool replaced = false;

	if (!net || !lladdr)
		return -EINVAL;
	if (ipv8_lladdr_is_zero(lladdr))
		return -EINVAL;
	if (oif < 0)
		return -EINVAL;

	neigh = kzalloc(sizeof(*neigh), GFP_ATOMIC);
	if (!neigh)
		return -ENOMEM;

	neigh->net = net;
	neigh->rn = rn;
	neigh->la = la;
	neigh->oif = oif;
	neigh->flags = flags | IPV8_NEIGH_FLAG_LLADDR_SET;
	memcpy(neigh->lladdr, lladdr, ETH_ALEN);

	spin_lock_irqsave(&ipv8_neigh_lock, lock_flags);
	list_for_each_entry(cur, &ipv8_neigh_tbl, list) {
		if (!net_eq(cur->net, net) || cur->rn != rn ||
		    cur->la != la || cur->oif != oif)
			continue;
		list_del_rcu(&cur->list);
		kfree_rcu(cur, rcu);
		replaced = true;
		break;
	}
	if (!replaced)
		ipv8_neigh_entries++;
	list_add_rcu(&neigh->list, &ipv8_neigh_tbl);
	spin_unlock_irqrestore(&ipv8_neigh_lock, lock_flags);

	return 0;
}

int ipv8_neigh_del(const struct net *net, __be32 rn, __be32 la, int oif)
{
	struct ipv8_neigh *neigh;
	unsigned long lock_flags;
	int err = -ENOENT;

	if (!net)
		return -EINVAL;

	spin_lock_irqsave(&ipv8_neigh_lock, lock_flags);
	list_for_each_entry(neigh, &ipv8_neigh_tbl, list) {
		if (!net_eq(neigh->net, net) || neigh->rn != rn ||
		    neigh->la != la || neigh->oif != oif)
			continue;
		list_del_rcu(&neigh->list);
		ipv8_neigh_entries--;
		kfree_rcu(neigh, rcu);
		err = 0;
		break;
	}
	spin_unlock_irqrestore(&ipv8_neigh_lock, lock_flags);

	return err;
}

/*
 * Lockless lookup.  The caller must hold an RCU read-side critical section;
 * copy it out before dropping the lock.
 */
struct ipv8_neigh *ipv8_neigh_lookup(const struct net *net, __be32 rn,
				     __be32 la, int oif)
{
	struct ipv8_neigh *neigh;

	list_for_each_entry_rcu(neigh, &ipv8_neigh_tbl, list) {
		if (net_eq(neigh->net, net) && neigh->rn == rn &&
		    neigh->la == la && neigh->oif == oif)
			return neigh;
	}

	return NULL;
}

unsigned int ipv8_neigh_count(const struct net *net)
{
	struct ipv8_neigh *neigh;
	unsigned int n = 0;

	if (!net)
		return 0;

	rcu_read_lock();
	list_for_each_entry_rcu(neigh, &ipv8_neigh_tbl, list) {
		if (net_eq(neigh->net, net))
			n++;
	}
	rcu_read_unlock();

	return n;
}

/*
 * Copy the entry for (net, rn, la, oif) into @out.
 */
int ipv8_neigh_get_one(const struct net *net, __be32 rn, __be32 la, int oif,
		       struct ipv8_neigh *out)
{
	struct ipv8_neigh *neigh;

	if (!net || !out)
		return -EINVAL;

	rcu_read_lock();
	neigh = ipv8_neigh_lookup(net, rn, la, oif);
	if (neigh && (neigh->flags & IPV8_NEIGH_FLAG_LLADDR_SET))
		*out = *neigh;
	else
		neigh = NULL;
	rcu_read_unlock();

	return neigh ? 0 : -ENOENT;
}

int ipv8_neigh_get_at(const struct net *net, unsigned int index,
		      struct ipv8_neigh *out)
{
	struct ipv8_neigh *neigh;
	unsigned int i = 0;
	int err = -ENOENT;

	if (!net || !out)
		return -EINVAL;

	rcu_read_lock();
	list_for_each_entry_rcu(neigh, &ipv8_neigh_tbl, list) {
		if (!net_eq(neigh->net, net))
			continue;
		if (i == index) {
			*out = *neigh;
			err = 0;
			break;
		}
		i++;
	}
	rcu_read_unlock();

	return err;
}

void ipv8_neigh_flush_net(const struct net *net)
{
	struct ipv8_neigh *neigh, *tmp;
	unsigned long lock_flags;
	bool removed = false;

	if (!net)
		return;

	spin_lock_irqsave(&ipv8_neigh_lock, lock_flags);
	list_for_each_entry_safe(neigh, tmp, &ipv8_neigh_tbl, list) {
		if (!net_eq(neigh->net, net))
			continue;
		list_del_rcu(&neigh->list);
		ipv8_neigh_entries--;
		kfree_rcu(neigh, rcu);
		removed = true;
	}
	spin_unlock_irqrestore(&ipv8_neigh_lock, lock_flags);

	if (removed)
		rcu_barrier();
}

void ipv8_neigh_flush_oif(const struct net *net, int oif)
{
	struct ipv8_neigh *neigh, *tmp;
	unsigned long lock_flags;

	if (!net || oif <= 0)
		return;

	spin_lock_irqsave(&ipv8_neigh_lock, lock_flags);
	list_for_each_entry_safe(neigh, tmp, &ipv8_neigh_tbl, list) {
		if (!net_eq(neigh->net, net) || neigh->oif != oif)
			continue;
		list_del_rcu(&neigh->list);
		ipv8_neigh_entries--;
		kfree_rcu(neigh, rcu);
	}
	spin_unlock_irqrestore(&ipv8_neigh_lock, lock_flags);
}

void ipv8_neigh_flush(void)
{
	struct ipv8_neigh *neigh, *tmp;
	unsigned long lock_flags;

	spin_lock_irqsave(&ipv8_neigh_lock, lock_flags);
	list_for_each_entry_safe(neigh, tmp, &ipv8_neigh_tbl, list) {
		list_del_rcu(&neigh->list);
		kfree_rcu(neigh, rcu);
	}
	ipv8_neigh_entries = 0;
	spin_unlock_irqrestore(&ipv8_neigh_lock, lock_flags);

	rcu_barrier();
}

int ipv8_neigh_init(void)
{
	INIT_LIST_HEAD(&ipv8_neigh_tbl);
	ipv8_neigh_entries = 0;
	spin_lock_init(&ipv8_neigh_lock);
	return 0;
}

void ipv8_neigh_exit(void)
{
	ipv8_neigh_flush();
}
