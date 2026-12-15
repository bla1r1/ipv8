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

#endif /* _IPV8_COMPAT_H */
