// SPDX-License-Identifier: GPL-2.0
/* IPv8 (draft-thain-ipv8-03) protocol core: RX path, IPv4 fallback, and module glue. */
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/skbuff.h>
#include <linux/netdevice.h>
#include <linux/ip.h>
#include <linux/udp.h>
#include <linux/tcp.h>
#include <linux/icmp.h>
#include <net/ip.h>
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
	/*
	 * IHL counts 32-bit words, so any hlen >= IPV8_MIN_HDR_LEN that is a
	 * multiple of 4 is valid (up to 60 bytes of header + options).
	 */
	if (hlen < IPV8_MIN_HDR_LEN || (hlen % 4) || hlen > 60)
		return 0;

	return csum_fold(skb_checksum(skb, 0, hlen, 0)) == 0;
}

__sum16 ipv8_hdr_calc_csum(struct ipv8hdr *iph, unsigned int hlen)
{
	iph->check = 0;
	return ip_fast_csum((const void *)iph, hlen / 4);
}

/*
 * IPv4-compatible fallback (draft-thain-ipv8-03 §7.2):
 * Strip the 8-byte route-number block (converting 28B IPv8 header with RN=0
 * into a standard 20B IPv4 header) and re-inject into Linux's IPv4 stack.
 */
static int ipv8_repack_v4(struct sk_buff *skb, unsigned int hlen)
{
	struct ipv8hdr old;
	struct iphdr *ip4;
	unsigned int extra;

	if (!skb->dev || hlen < IPV8_MIN_HDR_LEN || skb_ensure_writable(skb, hlen))
		return -1;
	extra = hlen - IPV8_MIN_HDR_LEN;
	old = *ipv8_hdr(skb);
	skb_scrub_packet(skb, false);
	skb_pull(skb, 8 + extra);

	ip4 = (struct iphdr *)skb->data;
	ip4->version	= 4;
	ip4->ihl	= 5;
	ip4->tos	= old.tos;
	ip4->tot_len	= htons(ntohs(old.tot_len) - 8 - extra);
	ip4->id		= old.id;
	ip4->frag_off	= old.frag_off;
	ip4->ttl	= old.ttl;
	ip4->protocol	= old.protocol;
	ip4->saddr	= old.saddr_la;
	ip4->daddr	= old.daddr_la;
	ip4->check	= 0;
	ip_send_check(ip4);

	skb->protocol = htons(ETH_P_IP);
	skb->pkt_type = PACKET_HOST;
	skb->ip_summed = CHECKSUM_NONE;
	skb_reset_mac_header(skb);
	skb_reset_network_header(skb);
	skb_set_transport_header(skb, ip4->ihl * 4);

	/*
	 * Strip saddr_rn/daddr_rn out of the L4 pseudo-header checksum so VRF
	 * decapsulation produces valid UDP/TCP checksums for the IPv4 stack.
	 */
	if (!(old.frag_off & htons(IP_OFFSET)) &&
	    (old.saddr_rn || old.daddr_rn)) {
		if (old.protocol == IPPROTO_UDP &&
		    pskb_may_pull(skb, sizeof(*ip4) + sizeof(struct udphdr))) {
			struct udphdr *uh = (struct udphdr *)(skb->data + sizeof(*ip4));

			if (uh->check) {
				inet_proto_csum_replace4(&uh->check, skb,
							 old.saddr_rn, 0, true);
				inet_proto_csum_replace4(&uh->check, skb,
							 old.daddr_rn, 0, true);
				if (!uh->check)
					uh->check = CSUM_MANGLED_0;
			}
		} else if (old.protocol == IPPROTO_TCP &&
			   pskb_may_pull(skb, sizeof(*ip4) + sizeof(struct tcphdr))) {
			struct tcphdr *th = (struct tcphdr *)(skb->data + sizeof(*ip4));

			inet_proto_csum_replace4(&th->check, skb,
						 old.saddr_rn, 0, true);
			inet_proto_csum_replace4(&th->check, skb,
						 old.daddr_rn, 0, true);
		}
	}

	return 0;
}

static int ipv8_v4_fallback(struct sk_buff *skb, unsigned int hlen)
{
	struct net *net = skb->dev ? dev_net(skb->dev) : &init_net;

	if (ipv8_repack_v4(skb, hlen)) {
		atomic64_inc(&ipv8_net_stats(net)->rx_dropped);
		kfree_skb(skb);
		return NET_RX_DROP;
	}

	ipv8_netif_rx(skb);
	return NET_RX_SUCCESS;
}

/*
 * VRF forwarding mode (draft-thain-ipv8-03 §5.2 / §8): hand the decapsulated
 * IPv4 packet to the "vrf8-<hex RN>" VRF device of the destination route
 * number, falling back to the route's output device when that VRF is absent.
 */
int ipv8_vrf_forward(struct sk_buff *skb, unsigned int hlen, __be32 daddr_rn,
		     int oif)
{
	char vrf_name[IFNAMSIZ];
	struct net *net;
	struct net_device *vrf;

	if (!skb->dev) {
		atomic64_inc(&ipv8_net_stats(&init_net)->rx_dropped);
		kfree_skb(skb);
		return NET_RX_DROP;
	}

	/* skb_scrub_packet() may clear skb->dev, so resolve the netns first. */
	net = dev_net(skb->dev);

	if (ipv8_repack_v4(skb, hlen)) {
		atomic64_inc(&ipv8_net_stats(net)->rx_dropped);
		kfree_skb(skb);
		return NET_RX_DROP;
	}

	/*
	 * VRF device names are limited to IFNAMSIZ (16) bytes, so the decimal
	 * "ipv8-asn-<RN>" form truncates for RN >= 1000000 (e.g. 1000000 and
	 * 100000 both become "ipv8-asn-100000").  Prefer the fixed-width
	 * "vrf8-<hex RN>" form, which is unique for every 32-bit RN, and fall
	 * back to the decimal name for small RNs.
	 */
	snprintf(vrf_name, sizeof(vrf_name), "vrf8-%08x",
		 ntohl(daddr_rn));

	rcu_read_lock();
	vrf = dev_get_by_name_rcu(net, vrf_name);
	if (!vrf && ntohl(daddr_rn) <= 999999u) {
		snprintf(vrf_name, sizeof(vrf_name), "ipv8-asn-%u",
			 ntohl(daddr_rn));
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
	struct ipv8hdr *iph;
	struct ipv8_route *rt;
	unsigned int hlen, tot_len;
	u8 fwd_mode;
	int oif;
	__be32 nexthop_la;
	__be32 tunnel_v4_dst;

	skb = skb_share_check(skb, GFP_ATOMIC);
	if (!skb)
		return NET_RX_DROP;

	/*
	 * Frames addressed to another host must not reach the IPv8 stack.
	 * (Tunnelled packets are scrubbed, so they stay PACKET_HOST.)
	 */
	if (skb->dev && skb->pkt_type == PACKET_OTHERHOST)
		goto drop;

	if (unlikely(!pskb_may_pull(skb, IPV8_MIN_HDR_LEN)))
		goto drop;

	iph = ipv8_hdr(skb);
	if (unlikely(ipv8_ver(iph) != IPV8_VERSION))
		goto drop;

	hlen = ipv8_hdr_len(iph);
	if (unlikely(ipv8_hdrlen(iph) < IPV8_MIN_IHL || hlen > skb->len))
		goto drop;
	if (unlikely(!pskb_may_pull(skb, hlen)))
		goto drop;
	iph = ipv8_hdr(skb);

	tot_len = ntohs(iph->tot_len);
	if (unlikely(tot_len < hlen || tot_len > skb->len))
		goto drop;
	/* Trim Ethernet padding so the payload length matches tot_len. */
	if (unlikely(pskb_trim_rcsum(skb, tot_len)))
		goto drop;
	iph = ipv8_hdr(skb);

	if (unlikely(!ipv8_hdr_csum_ok(skb, hlen)))
		goto drop;

	/* Drop unreassembled IPv8 fragments rather than delivering partial L4. */
	if (unlikely(iph->frag_off & htons(IP_MF | IP_OFFSET)))
		goto drop;

	net = skb->dev ? dev_net(skb->dev) : &init_net;

	atomic64_inc(&ipv8_net_stats(net)->rx_packets);
	atomic64_add(skb->len, &ipv8_net_stats(net)->rx_bytes);

	/* IPv4-compatible form: both route numbers are zero. */
	if (!iph->saddr_rn && !iph->daddr_rn) {
		atomic64_inc(&ipv8_net_stats(net)->rx_v4_compat);
		return ipv8_v4_fallback(skb, hlen);
	}

	if (ipv8_sock_rcv(net, skb, iph, hlen) == 0)
		return NET_RX_SUCCESS;

	/* ipv8_sock_rcv() may have pulled/linearized the skb. */
	iph = ipv8_hdr(skb);

	if (ipv8_icmp_rcv(net, skb, iph, hlen) == 0)
		return NET_RX_SUCCESS;

	/* ipv8_icmp_rcv() may have pulled/linearized the skb. */
	iph = ipv8_hdr(skb);

	/* Packets addressed to our own local locator must not be forwarded. */
	rcu_read_lock();
	if (ipv8_addr_is_local(net, iph->daddr_rn, iph->daddr_la, -1)) {
		rcu_read_unlock();
		if (skb->pkt_type == PACKET_HOST &&
		    iph->protocol != IPPROTO_ICMP)
			ipv8_icmp_send_error(net, skb, iph, hlen,
					     ICMP_DEST_UNREACH,
					     ICMP_PORT_UNREACH);
		goto drop;
	}
	rcu_read_unlock();

	/* Do not forward broadcast/multicast frames or emit ICMP errors on them. */
	if (skb->pkt_type != PACKET_HOST)
		goto drop;

	if (unlikely(iph->ttl <= 1)) {
		ipv8_icmp_send_error(net, skb, iph, hlen, ICMP_TIME_EXCEEDED,
				     ICMP_EXC_TTL);
		goto drop;
	}

	rcu_read_lock();
	rt = ipv8_fib_lookup(net, iph->daddr_rn, iph->daddr_la);
	if (!rt) {
		rcu_read_unlock();
		ipv8_icmp_send_error(net, skb, iph, hlen, ICMP_DEST_UNREACH,
				     ICMP_NET_UNREACH);
		goto drop;
	}
	fwd_mode = rt->fwd_mode;
	oif = rt->oif;
	tunnel_v4_dst = rt->tunnel_v4_dst;
	nexthop_la = rt->gw_la ? rt->gw_la : iph->daddr_la;
	rcu_read_unlock();

	if (fwd_mode == IPV8_FWD_VRF)
		return ipv8_vrf_forward(skb, hlen, iph->daddr_rn, oif);

	if (unlikely(skb_ensure_writable(skb, hlen)))
		goto drop;
	iph = ipv8_hdr(skb);
	iph->ttl--;
	iph->check = ipv8_hdr_calc_csum(iph, hlen);

	atomic64_inc(&ipv8_net_stats(net)->fwd_packets);

	if (tunnel_v4_dst) {
		if (skb->len > 0xFFFFu - sizeof(struct iphdr))
			goto drop;
		ipv8_tunnel_xmit(net, skb, tunnel_v4_dst);
		return NET_RX_SUCCESS;
	}

	if (oif > 0) {
		if (ipv8_dev_xmit_oif(net, skb, oif, iph->daddr_rn,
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

	dev_add_pack(&ipv8_packet_type);
	pr_info("ipv8: loaded (ETH_P_IPV8 0x%04x, hdr %u bytes)\n",
		ETH_P_IPV8, (unsigned int)IPV8_MIN_HDR_LEN);
	return 0;
}

static void __exit ipv8_exit(void)
{
	dev_remove_pack(&ipv8_packet_type);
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
MODULE_AUTHOR("IPv8 draft-thain-ipv8-03");
MODULE_DESCRIPTION("IPv8 (draft-thain-ipv8-03) network protocol module");
MODULE_VERSION("0.3");
