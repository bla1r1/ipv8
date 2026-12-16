// SPDX-License-Identifier: GPL-2.0
/* IPv8 (draft-thain-ipv8-04) protocol core: RX path, IPv4 fallback, and module glue. */
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/skbuff.h>
#include <linux/netdevice.h>
#include <linux/ip.h>
#include <linux/icmp.h>
#include <net/ip.h>
#include <linux/if_ether.h>
#include <uapi/linux/ipv8.h>
#include "ipv8_internal.h"

#define IPV8_LAYOUT_CHECK(f, off) BUILD_BUG_ON(offsetof(struct ipv8_shim, f) != (off))

struct ipv8_stats ipv8_stats;

/*
 * IPv4-compatible fallback (draft-thain-ipv8-04 §7.4):
 * Strip the 12-byte shim and re-inject the unmodified IPv4 packet into
 * Linux's IPv4 stack.
 */
static int ipv8_repack_v4(struct sk_buff *skb)
{
	struct iphdr *ip4;

	if (!skb->dev || skb->len < IPV8_MIN_HDR_LEN)
		return -1;
	skb_scrub_packet(skb, false);
	skb_pull(skb, IPV8_SHIM_LEN);

	ip4 = (struct iphdr *)skb->data;
	skb->protocol = htons(ETH_P_IP);
	skb->pkt_type = PACKET_HOST;
	skb->ip_summed = CHECKSUM_NONE;
	skb_reset_mac_header(skb);
	skb_reset_network_header(skb);
	skb_set_transport_header(skb, ip4->ihl * 4);

	return 0;
}

static int ipv8_v4_fallback(struct sk_buff *skb)
{
	struct net *net = skb->dev ? dev_net(skb->dev) : &init_net;

	if (ipv8_repack_v4(skb)) {
		atomic64_inc(&ipv8_net_stats(net)->rx_dropped);
		kfree_skb(skb);
		return NET_RX_DROP;
	}

	ipv8_netif_rx(skb);
	return NET_RX_SUCCESS;
}

/*
 * VRF / Provider Edge forwarding mode (draft-thain-ipv8-04 §7.7): strip the
 * 12-byte shim and hand the inner IPv4 packet to the VRF device
 * "ipv8-xxxx-xxxx" (falling back to "vrf8-<hex>", "ipv8-asn-<RN>", or oif).
 */
int ipv8_vrf_forward(struct sk_buff *skb, __be32 daddr_rn, int oif)
{
	char vrf_name[IFNAMSIZ];
	struct net *net;
	struct net_device *vrf;
	u32 rn_host = ntohl(daddr_rn);

	if (!skb->dev) {
		atomic64_inc(&ipv8_net_stats(&init_net)->rx_dropped);
		kfree_skb(skb);
		return NET_RX_DROP;
	}

	/* skb_scrub_packet() may clear skb->dev, so resolve the netns first. */
	net = dev_net(skb->dev);

	if (ipv8_repack_v4(skb)) {
		atomic64_inc(&ipv8_net_stats(net)->rx_dropped);
		kfree_skb(skb);
		return NET_RX_DROP;
	}

	snprintf(vrf_name, sizeof(vrf_name), "ipv8-%04x-%04x",
		 (u16)(rn_host >> 16), (u16)rn_host);

	rcu_read_lock();
	vrf = dev_get_by_name_rcu(net, vrf_name);
	if (!vrf) {
		snprintf(vrf_name, sizeof(vrf_name), "vrf8-%08x", rn_host);
		vrf = dev_get_by_name_rcu(net, vrf_name);
	}
	if (!vrf && rn_host <= 999999u) {
		snprintf(vrf_name, sizeof(vrf_name), "ipv8-asn-%u", rn_host);
		vrf = dev_get_by_name_rcu(net, vrf_name);
	}
	if (!vrf && oif > 0)
		vrf = dev_get_by_index_rcu(net, oif);
	if (!vrf || !(vrf->flags & IFF_UP)) {
		rcu_read_unlock();
		atomic64_inc(&ipv8_net_stats(net)->rx_dropped);
		kfree_skb(skb);
		return NET_RX_DROP;
	}

	dev_hold(vrf);
	skb->dev = vrf;
	rcu_read_unlock();

	atomic64_inc(&ipv8_net_stats(net)->fwd_packets);
	ipv8_netif_rx(skb);
	dev_put(vrf);
	return NET_RX_SUCCESS;
}

int ipv8_rcv_skb(struct sk_buff *skb)
{
	struct net *net;
	struct ipv8_shim *shim;
	struct iphdr *ip4;
	struct ipv8_route *rt;
	unsigned int hlen, ip4_len, tot_len;
	u8 fwd_mode;
	int oif;
	__be32 nexthop_la;
	__be32 tunnel_v4_dst;

	skb = skb_share_check(skb, GFP_ATOMIC);
	if (!skb)
		return NET_RX_DROP;

	net = skb->dev ? dev_net(skb->dev) : &init_net;

	/*
	 * Frames addressed to another host must not reach the IPv8 stack.
	 * (Tunnelled packets are scrubbed, so they stay PACKET_HOST.)
	 */
	if (skb->dev && skb->pkt_type == PACKET_OTHERHOST)
		goto drop;

	if (unlikely(!pskb_may_pull(skb, IPV8_MIN_HDR_LEN)))
		goto drop;

	shim = ipv8_shim_hdr(skb);
	ip4 = ipv8_inner_ip4(skb);
	if (unlikely(ipv8_shim_ver(shim) != IPV8_VERSION))
		goto drop;
	if (unlikely(ip4->version != 4 || ip4->ihl < 5))
		goto drop;

	ip4_len = ip4->ihl * 4;
	hlen = IPV8_SHIM_LEN + ip4_len;
	if (unlikely(!pskb_may_pull(skb, hlen)))
		goto drop;
	shim = ipv8_shim_hdr(skb);
	ip4 = ipv8_inner_ip4(skb);

	tot_len = ntohs(ip4->tot_len);
	if (unlikely(tot_len < ip4_len || IPV8_SHIM_LEN + tot_len > skb->len))
		goto drop;
	/* Trim Ethernet padding so the payload length matches shim + ip4->tot_len. */
	if (unlikely(pskb_trim_rcsum(skb, IPV8_SHIM_LEN + tot_len)))
		goto drop;
	shim = ipv8_shim_hdr(skb);
	ip4 = ipv8_inner_ip4(skb);

	if (unlikely(ip_fast_csum((const void *)ip4, ip4->ihl) != 0))
		goto drop;

	/* Drop unreassembled IPv4 fragments rather than delivering partial L4. */
	if (unlikely(ip4->frag_off & htons(IP_MF | IP_OFFSET)))
		goto drop;

	/* Section 7.7 rule 0: reserved system/masking RNs (224.x, 255.x) drop. */
	if (unlikely(ipv8_rn_is_drop(shim->saddr_rn) ||
		     ipv8_rn_is_drop(shim->daddr_rn)))
		goto drop;

	atomic64_inc(&ipv8_net_stats(net)->rx_packets);
	atomic64_add(skb->len, &ipv8_net_stats(net)->rx_bytes);

	/* IPv4-compatible form (draft-thain-ipv8-04 §7.4): dst RN == 0. */
	if (!shim->daddr_rn) {
		atomic64_inc(&ipv8_net_stats(net)->rx_v4_compat);
		return ipv8_v4_fallback(skb);
	}

	if (ipv8_sock_rcv(net, skb, shim, ip4, hlen) == 0)
		return NET_RX_SUCCESS;

	/* ipv8_sock_rcv() may have pulled/linearized the skb. */
	shim = ipv8_shim_hdr(skb);
	ip4 = ipv8_inner_ip4(skb);

	if (ipv8_icmp_rcv(net, skb, shim, ip4, hlen) == 0)
		return NET_RX_SUCCESS;

	/* ipv8_icmp_rcv() may have pulled/linearized the skb. */
	shim = ipv8_shim_hdr(skb);
	ip4 = ipv8_inner_ip4(skb);

	/* Packets addressed to our own local locator must not be forwarded. */
	rcu_read_lock();
	if (ipv8_addr_is_local(net, shim->daddr_rn, ip4->daddr, -1)) {
		rcu_read_unlock();
		if (skb->pkt_type == PACKET_HOST &&
		    ip4->protocol != IPPROTO_ICMP)
			ipv8_icmp_send_error(net, skb, shim, ip4, hlen,
					     ICMP_DEST_UNREACH,
					     ICMP_PORT_UNREACH);
		goto drop;
	}
	rcu_read_unlock();

	/* Do not forward broadcast/multicast frames or emit ICMP errors on them. */
	if (skb->pkt_type != PACKET_HOST)
		goto drop;

	if (!ipv8_net_ip_forward(net))
		goto drop;

	if (unlikely(ip4->ttl <= 1)) {
		ipv8_icmp_send_error(net, skb, shim, ip4, hlen,
				     ICMP_TIME_EXCEEDED, ICMP_EXC_TTL);
		goto drop;
	}

	rcu_read_lock();
	rt = ipv8_fib_lookup(net, shim->daddr_rn, ip4->daddr);
	if (!rt) {
		rcu_read_unlock();
		ipv8_icmp_send_error(net, skb, shim, ip4, hlen,
				     ICMP_DEST_UNREACH, ICMP_NET_UNREACH);
		goto drop;
	}
	fwd_mode = rt->fwd_mode;
	oif = rt->oif;
	tunnel_v4_dst = rt->tunnel_v4_dst;
	nexthop_la = rt->gw_la ? rt->gw_la : ip4->daddr;
	rcu_read_unlock();

	if (fwd_mode == IPV8_FWD_VRF)
		return ipv8_vrf_forward(skb, shim->daddr_rn, oif);

	if (unlikely(skb_ensure_writable(skb, hlen)))
		goto drop;
	shim = ipv8_shim_hdr(skb);
	ip4 = ipv8_inner_ip4(skb);
	ip4->ttl--;
	ip_send_check(ip4);

	atomic64_inc(&ipv8_net_stats(net)->fwd_packets);

	if (tunnel_v4_dst) {
		if (skb->len > 0xFFFFu - sizeof(struct iphdr))
			goto drop;
		ipv8_tunnel_xmit(net, skb, tunnel_v4_dst);
		return NET_RX_SUCCESS;
	}

	if (oif > 0) {
		if (ipv8_dev_xmit_oif(net, skb, oif, shim->daddr_rn,
				      nexthop_la, true) < 0) {
			atomic64_inc(&ipv8_net_stats(net)->rx_dropped);
			return NET_RX_DROP;
		}
		return NET_RX_SUCCESS;
	}

	/* No output device: the packet is not for us, drop it. */
drop:
	atomic64_inc(&ipv8_net_stats(net)->rx_dropped);
	kfree_skb(skb);
	return NET_RX_DROP;
}

static int ipv8_rcv(struct sk_buff *skb, struct net_device *dev,
		    struct packet_type *pt, struct net_device *orig_dev)
{
	return ipv8_rcv_skb(skb);
}

static struct packet_type ipv8_packet_type = {
	.type = cpu_to_be16(ETH_P_IPV8),
	.func = ipv8_rcv,
};

static int __init ipv8_init(void)
{
	int err;

	IPV8_LAYOUT_CHECK(ver_cf, 0);
	IPV8_LAYOUT_CHECK(saddr_rn, 4);
	IPV8_LAYOUT_CHECK(daddr_rn, 8);
	BUILD_BUG_ON(sizeof(struct ipv8_shim) != IPV8_SHIM_LEN);

	err = ipv8_neigh_init();
	if (err)
		return err;

	err = ipv8_addr_init();
	if (err) {
		ipv8_neigh_exit();
		return err;
	}

	err = ipv8_genl_init();
	if (err) {
		ipv8_addr_exit();
		ipv8_neigh_exit();
		return err;
	}

	err = ipv8_dev_init();
	if (err) {
		ipv8_genl_exit();
		ipv8_addr_exit();
		ipv8_neigh_exit();
		return err;
	}

	err = ipv8_tunnel_init();
	if (err) {
		ipv8_dev_exit();
		ipv8_genl_exit();
		ipv8_addr_exit();
		ipv8_neigh_exit();
		return err;
	}

	err = ipv8_sock_init();
	if (err) {
		ipv8_tunnel_exit();
		ipv8_dev_exit();
		ipv8_genl_exit();
		ipv8_addr_exit();
		ipv8_neigh_exit();
		return err;
	}

	err = ipv8_arp_init();
	if (err) {
		ipv8_sock_exit();
		ipv8_tunnel_exit();
		ipv8_dev_exit();
		ipv8_genl_exit();
		ipv8_addr_exit();
		ipv8_neigh_exit();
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
	ipv8_arp_exit();
	ipv8_sock_exit();
	ipv8_tunnel_exit();
	ipv8_dev_exit();
	ipv8_genl_exit();
	ipv8_addr_exit();
	ipv8_neigh_exit();
	ipv8_fib_flush();
	pr_info("ipv8: unloaded\n");
}

module_init(ipv8_init);
module_exit(ipv8_exit);
MODULE_LICENSE("GPL");
MODULE_AUTHOR("Blair <86945346+bla1r1@users.noreply.github.com>");
MODULE_DESCRIPTION("IPv8 (draft-thain-ipv8-04) network protocol module");
MODULE_VERSION("0.4");
