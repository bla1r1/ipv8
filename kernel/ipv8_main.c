// SPDX-License-Identifier: GPL-2.0
/* IPv8 (draft-thain-ipv8-03) protocol core: RX path and module glue. */
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/skbuff.h>
#include <linux/netdevice.h>
#include <linux/ip.h>
#include <linux/if_ether.h>
#include <uapi/linux/ipv8.h>
#include "ipv8_internal.h"

#define IPV8_LAYOUT_CHECK(f, off) BUILD_BUG_ON(offsetof(struct ipv8hdr, f) != (off))

struct ipv8_stats ipv8_stats;

static inline struct ipv8hdr *ipv8_hdr(const struct sk_buff *skb)
{
	return (struct ipv8hdr *)skb->data;
}

/* RFC 1071 one's complement checksum over the IPv8 header. */
int ipv8_hdr_csum_ok(const struct sk_buff *skb, unsigned int hlen)
{
	struct ipv8hdr buf, *iph;

	if (hlen < IPV8_MIN_HDR_LEN || (hlen % 4) || hlen > sizeof(buf))
		return 0;

	iph = skb_header_pointer(skb, 0, sizeof(buf), &buf);
	if (!iph)
		return 0;

	buf = *iph;
	return ip_fast_csum((const void *)&buf, hlen / 4) == 0;
}

static int ipv8_rcv(struct sk_buff *skb, struct net_device *dev,
		    struct packet_type *pt, struct net_device *orig_dev)
{
	struct ipv8hdr *iph;
	struct ipv8_route *rt;
	unsigned int hlen;

	if (unlikely(!pskb_may_pull(skb, IPV8_MIN_HDR_LEN)))
		goto drop;

	iph = ipv8_hdr(skb);
	if (unlikely(ipv8_ver(iph) != IPV8_VERSION))
		goto drop;

	hlen = ipv8_hdr_len(iph);
	if (unlikely(ipv8_hdrlen(iph) < IPV8_MIN_IHL || hlen > skb->len))
		goto drop;
	if (unlikely(ntohs(iph->tot_len) < hlen))
		goto drop;
	if (unlikely(!ipv8_hdr_csum_ok(skb, hlen)))
		goto drop;

	atomic64_inc(&ipv8_stats.rx_packets);
	atomic64_add(skb->len, &ipv8_stats.rx_bytes);

	/* IPv4-compatible form: both route numbers are zero. */
	if (!iph->saddr_rn && !iph->daddr_rn)
		atomic64_inc(&ipv8_stats.rx_v4_compat);

	rt = ipv8_fib_lookup(iph->daddr_rn, iph->daddr_la);
	if (!rt)
		goto drop;
	if (unlikely(iph->ttl <= 1))
		goto drop;

	iph->ttl--;

	if (rt->fwd_mode == IPV8_FWD_VRF)
		goto drop;	/* VRF forwarding: later milestone */

	atomic64_inc(&ipv8_stats.fwd_packets);
drop:
	atomic64_inc(&ipv8_stats.rx_dropped);
	kfree_skb(skb);
	return NET_RX_DROP;
}

static struct packet_type ipv8_packet_type = {
	.type = cpu_to_be16(ETH_P_IPV8),
	.func = ipv8_rcv,
};

static int __init ipv8_init(void)
{
	int err;

	IPV8_LAYOUT_CHECK(version_ihl, 0);
	IPV8_LAYOUT_CHECK(tos, 1);
	IPV8_LAYOUT_CHECK(tot_len, 2);
	IPV8_LAYOUT_CHECK(id, 4);
	IPV8_LAYOUT_CHECK(frag_off, 6);
	IPV8_LAYOUT_CHECK(ttl, 8);
	IPV8_LAYOUT_CHECK(protocol, 9);
	IPV8_LAYOUT_CHECK(check, 10);
	IPV8_LAYOUT_CHECK(saddr_rn, 12);
	IPV8_LAYOUT_CHECK(saddr_la, 16);
	IPV8_LAYOUT_CHECK(daddr_rn, 20);
	IPV8_LAYOUT_CHECK(daddr_la, 24);
	BUILD_BUG_ON(sizeof(struct ipv8hdr) != IPV8_MIN_HDR_LEN);

	err = ipv8_genl_init();
	if (err)
		return err;

	err = ipv8_dev_init();
	if (err) {
		ipv8_genl_exit();
		return err;
	}

	dev_add_pack(&ipv8_packet_type);
	pr_info("ipv8: loaded (ETH_P_IPV8 0x%04x, hdr %u bytes)\n",
		ETH_P_IPV8, (unsigned int)IPV8_MIN_HDR_LEN);
	return 0;
}

static void __exit ipv8_exit(void)
{
	dev_remove_pack(&ipv8_packet_type);
	ipv8_dev_exit();
	ipv8_genl_exit();
	ipv8_fib_flush();
	pr_info("ipv8: unloaded\n");
}

module_init(ipv8_init);
module_exit(ipv8_exit);
MODULE_LICENSE("GPL");
MODULE_AUTHOR("IPv8 draft-thain-ipv8-03");
MODULE_DESCRIPTION("IPv8 (draft-thain-ipv8-03) network protocol module");
MODULE_VERSION("0.3");