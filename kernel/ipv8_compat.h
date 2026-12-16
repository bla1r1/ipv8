/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Kernel version compatibility layer for the IPv8 module.
 *
 * The module is built against Linux 5.15 .. 7.x.  Everything that changed in
 * the networking core between those releases is isolated here so the protocol
 * code itself stays version agnostic.
 */
#ifndef _IPV8_COMPAT_H
#define _IPV8_COMPAT_H

#include <linux/version.h>
#include <linux/netdevice.h>
#include <linux/socket.h>
#include <linux/percpu.h>
#include <linux/sysctl.h>
#include <linux/timer.h>
#include <net/ip_tunnels.h>

/*
 * bind()/connect() callbacks: commit 6.19 replaced the fixed-size
 * struct sockaddr with the flexible struct sockaddr_unsized.
 */
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 19, 0)
typedef struct sockaddr_unsized ipv8_sockaddr_t;
#else
typedef struct sockaddr ipv8_sockaddr_t;
#endif

/*
 * netif_rx() became callable from process context in 5.18 (commit 7b5bc8f1e0
 * removed netif_rx_ni()).
 */
static inline int ipv8_netif_rx(struct sk_buff *skb)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 18, 0)
	return netif_rx(skb);
#else
	return netif_rx_ni(skb);
#endif
}

/*
 * Per-CPU device statistics: since 6.9 the core allocates/frees them based on
 * dev->pcpu_stat_type; older kernels need an explicit netdev_alloc_pcpu_stats()
 * and free_percpu() in the driver.
 */
static inline int ipv8_dev_init_tstats(struct net_device *dev)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 9, 0)
	dev->pcpu_stat_type = NETDEV_PCPU_STAT_TSTATS;
	return 0;
#else
	dev->tstats = netdev_alloc_pcpu_stats(struct pcpu_sw_netstats);
	if (!dev->tstats)
		return -ENOMEM;
	return 0;
#endif
}

static inline void ipv8_dev_free_tstats(struct net_device *dev)
{
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 9, 0)
	if (dev->tstats) {
		free_percpu(dev->tstats);
		dev->tstats = NULL;
	}
#endif
}

/*
 * iptunnel_xmit(): Linux 6.13 added the trailing @ipcb_flags argument.
 */
static inline void ipv8_iptunnel_xmit(struct sock *sk, struct rtable *rt,
				      struct sk_buff *skb, __be32 src,
				      __be32 dst, u8 proto, u8 tos, u8 ttl,
				      __be16 df, bool xnet)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 13, 0)
	iptunnel_xmit(sk, rt, skb, src, dst, proto, tos, ttl, df, xnet, 0);
#else
	iptunnel_xmit(sk, rt, skb, src, dst, proto, tos, ttl, df, xnet);
#endif
}

/*
 * Prevent ipv80 from being moved across network namespaces.
 */
static inline void ipv8_dev_set_netns_immutable(struct net_device *dev)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 13, 0)
	dev->netns_immutable = true;
#elif LINUX_VERSION_CODE >= KERNEL_VERSION(6, 12, 0)
	dev->netns_local = true;
#else
	dev->features |= NETIF_F_NETNS_LOCAL;
#endif
}

/*
 * Per-netns sysctl registration: Linux 6.6 added register_net_sysctl_sz()
 * and deprecated sentinel entries in struct ctl_table arrays.
 */
static inline struct ctl_table_header *
ipv8_register_net_sysctl(struct net *net, const char *path,
			 struct ctl_table *table, size_t n_entries)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 6, 0)
	return register_net_sysctl_sz(net, path, table, n_entries);
#else
	(void)n_entries;
	return register_net_sysctl(net, path, table);
#endif
}

/*
 * Timer APIs: timer_delete_sync() replaced del_timer_sync() (6.2 / removed
 * in 6.15), and timer_container_of() replaced from_timer() in 6.16.
 */
static inline int ipv8_timer_delete_sync(struct timer_list *t)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 2, 0)
	return timer_delete_sync(t);
#else
	return del_timer_sync(t);
#endif
}

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 16, 0)
#define ipv8_from_timer(var, cb_timer, field) \
	timer_container_of(var, cb_timer, field)
#else
#define ipv8_from_timer(var, cb_timer, field) \
	from_timer(var, cb_timer, field)
#endif

/*
 * proto_ops->accept() replaced (int flags, bool kern) with
 * (struct proto_accept_arg *arg) in Linux 6.10.
 */
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 10, 0)
typedef struct proto_accept_arg *ipv8_accept_arg_t;
#define IPV8_DEFINE_ACCEPT(fn, sock, newsock, arg) \
	static int fn(struct socket *sock, struct socket *newsock, \
		      struct proto_accept_arg *arg)
static inline int ipv8_accept_flags(struct proto_accept_arg *arg)
{
	return arg->flags;
}
#else
typedef int ipv8_accept_arg_t;
#define IPV8_DEFINE_ACCEPT(fn, sock, newsock, arg) \
	static int fn(struct socket *sock, struct socket *newsock, \
		      int arg, bool kern)
static inline int ipv8_accept_flags(int flags)
{
	return flags;
}
#endif

#endif /* _IPV8_COMPAT_H */
