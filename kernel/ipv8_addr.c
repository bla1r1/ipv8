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
int ipv8_addr_add(__be32 rn, __be32 la, u8 prefix_len, int ifindex, u32 flags)
{
	struct ipv8_ifaddr *addr, *cur;
	unsigned long lock_flags;
	bool replaced = false;

	if (prefix_len > IPV8_MAX_PREFIX_LEN)
		return -EINVAL;
	if (ifindex < 0)
		return -EINVAL;

	addr = kzalloc(sizeof(*addr), GFP_KERNEL);
	if (!addr)
		return -ENOMEM;

	addr->rn = rn;
	addr->la = la;
	addr->prefix_len = prefix_len;
	addr->ifindex = ifindex;
	addr->flags = flags;

	spin_lock_irqsave(&ipv8_addr_lock, lock_flags);
	list_for_each_entry(cur, &ipv8_addr_tbl, list) {
		if (cur->rn != rn || cur->la != la ||
		    cur->prefix_len != prefix_len || cur->ifindex != ifindex)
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

int ipv8_addr_del(__be32 rn, __be32 la, u8 prefix_len, int ifindex)
{
	struct ipv8_ifaddr *addr;
	unsigned long lock_flags;
	int err = -ENOENT;

	spin_lock_irqsave(&ipv8_addr_lock, lock_flags);
	list_for_each_entry(addr, &ipv8_addr_tbl, list) {
		if (addr->rn != rn || addr->la != la ||
		    addr->prefix_len != prefix_len || addr->ifindex != ifindex)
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
bool ipv8_addr_is_local(__be32 rn, __be32 la, int ifindex)
{
	struct ipv8_ifaddr *addr;

	list_for_each_entry_rcu(addr, &ipv8_addr_tbl, list) {
		if (addr->rn != rn || addr->la != la)
			continue;
		if (ifindex >= 0 && addr->ifindex != ifindex)
			continue;
		return true;
	}

	return false;
}

unsigned int ipv8_addr_count(void)
{
	unsigned int n;

	rcu_read_lock();
	n = READ_ONCE(ipv8_addr_entries);
	rcu_read_unlock();

	return n;
}

/*
 * Copy the entry at @index into @out.  Entries are freed via kfree_rcu(), so
 * callers must not hold an RCU read-side critical section across the copy;
 * this function opens its own.
 */
int ipv8_addr_get_at(unsigned int index, struct ipv8_ifaddr *out)
{
	struct ipv8_ifaddr *addr;
	unsigned int i = 0;
	int err = -ENOENT;

	if (!out)
		return -EINVAL;

	rcu_read_lock();
	list_for_each_entry_rcu(addr, &ipv8_addr_tbl, list) {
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
