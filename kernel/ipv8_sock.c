// SPDX-License-Identifier: GPL-2.0
#include <linux/module.h>
#include <linux/net.h>
#include <linux/skbuff.h>
#include <linux/ip.h>
#include <linux/udp.h>
#include <linux/if_ether.h>
#include <linux/netdevice.h>
#include <linux/capability.h>
#include <linux/rcupdate.h>
#include <linux/netfilter.h>
#include <net/checksum.h>
#include <net/net_namespace.h>
#include <uapi/linux/ipv8.h>
#include "ipv8_internal.h"

struct ipv8_skb_cb { __be32 saddr_rn; __be32 saddr_la; __be16 sport; };

struct ipv8_sock {
	struct sock sk;
	__be32 bind_rn, bind_la, peer_rn, peer_la;
	__be16 bind_port, peer_port;
	bool connected;
	struct list_head node;
};

#define ipv8_sk(s) ((struct ipv8_sock *)(s))
#define IPV8_CB(s) ((struct ipv8_skb_cb *)(s)->cb)

static LIST_HEAD(ipv8_sock_list);
static DEFINE_SPINLOCK(ipv8_sock_lock);
static struct proto ipv8_proto = { .name = "IPV8", .owner = THIS_MODULE,
				   .obj_size = sizeof(struct ipv8_sock) };
static const struct proto_ops ipv8_dgram_ops;

__sum16 ipv8_l4_csum(__be32 srn, __be32 sla, __be32 drn, __be32 dla,
		     u8 proto, unsigned int len, const struct sk_buff *skb,
		     unsigned int off)
{
	struct {
		__be32 srn;
		__be32 sla;
		__be32 drn;
		__be32 dla;
		__be32 proto_len;
	} ph = {
		.srn = srn,
		.sla = sla,
		.drn = drn,
		.dla = dla,
		.proto_len = htonl(((u32)proto << 16) | (u32)len),
	};
	__wsum csum = csum_partial(&ph, sizeof(ph), 0);

	csum = skb_checksum(skb, off, len, csum);
	return csum_fold(csum);
}

bool ipv8_sock_addr_local_ok(struct net *net, __be32 rn, __be32 la)
{
	bool local;

	if (ipv8_addr_count(net) == 0)
		return true;
	rcu_read_lock();
	local = ipv8_addr_is_local(net, rn, la, -1);
	rcu_read_unlock();
	return local;
}

static int ipv8_local_out_finish(struct net *net, struct sock *sk,
				 struct sk_buff *skb)
{
	const struct ipv8_shim *shim;
	const struct iphdr *ip4;
	struct ipv8_route *rt;
	u8 mode;
	int oif;
	__be32 drn, tun, nexthop_la;

	skb_reset_network_header(skb);
	shim = ipv8_shim_hdr(skb);
	ip4 = ipv8_inner_ip4(skb);
	drn = shim->daddr_rn;

	rcu_read_lock();
	rt = ipv8_fib_lookup(net, drn, ip4->daddr);
	if (!rt) {
		rcu_read_unlock();
		kfree_skb(skb);
		return -ENETUNREACH;
	}
	mode = rt->fwd_mode;
	oif = rt->oif;
	tun = rt->tunnel_v4_dst;
	nexthop_la = rt->gw_la ? rt->gw_la : ip4->daddr;
	rcu_read_unlock();

	return ipv8_sock_xmit_finish(net, skb, drn, mode, oif, tun, nexthop_la);
}

int ipv8_sock_xmit_finish(struct net *net, struct sk_buff *skb, __be32 drn,
			  u8 mode, int oif, __be32 tun, __be32 nexthop_la)
{
	atomic64_inc(&ipv8_net_stats(net)->tx_packets);
	atomic64_add(skb->len, &ipv8_net_stats(net)->tx_bytes);
	skb_reset_network_header(skb);

	if (tun)
		return ipv8_tunnel_xmit(net, skb, tun);
	if (mode == IPV8_FWD_VRF) {
		skb->dev = ipv8_dev_get(net);
		if (!skb->dev) {
			kfree_skb(skb);
			return -ENODEV;
		}
		ipv8_vrf_forward(skb, drn, oif);
		return 0;
	}
	if (oif > 0) {
		__be32 nh_rn = (nexthop_la != ipv8_inner_ip4(skb)->daddr) ?
			htonl(0xffffffffu) : drn;

		return ipv8_dev_xmit_oif(net, skb, oif, nh_rn,
					 nexthop_la, true);
	}

	skb->dev = ipv8_dev_get(net);
	if (!skb->dev) {
		kfree_skb(skb);
		return -ENODEV;
	}
	ipv8_rcv_skb(skb);
	return 0;
}

int ipv8_sock_xmit_skb(struct net *net, struct sk_buff *skb, __be32 drn,
		       u8 mode, int oif, __be32 tun, __be32 nexthop_la)
{
	struct net_device *out = NULL;
	int err;

	(void)drn;
	(void)mode;
	(void)tun;
	(void)nexthop_la;

	if (oif > 0) {
		rcu_read_lock();
		out = dev_get_by_index_rcu(net, oif);
		if (out)
			dev_hold(out);
		rcu_read_unlock();
	}

	skb_set_network_header(skb, IPV8_SHIM_LEN);
	err = NF_HOOK(NFPROTO_IPV4, NF_INET_LOCAL_OUT, net, skb->sk, skb,
		      NULL, out, ipv8_local_out_finish);
	if (out)
		dev_put(out);
	return err;
}

static bool ipv8_busy_locked(struct sock *sk, __be16 port, __be32 rn, __be32 la)
{
	struct ipv8_sock *o;

	list_for_each_entry(o, &ipv8_sock_list, node) {
		if (&o->sk == sk)
			continue;
		if (o->bind_port != port || sock_net(&o->sk) != sock_net(sk))
			continue;
		if ((rn && o->bind_rn && o->bind_rn != rn) ||
		    (la && o->bind_la && o->bind_la != la))
			continue;
		return true;
	}
	return false;
}

static __be16 ipv8_new_port_locked(struct sock *sk, __be32 rn, __be32 la)
{
	static u32 next = 32768;
	u32 tries;

	for (tries = 0; tries <= 60999 - 32768; tries++) {
		u32 p = next++;
		__be16 port = htons((u16)p);

		if (next > 60999)
			next = 32768;
		if (!ipv8_busy_locked(sk, port, rn, la))
			return port;
	}
	return 0;
}

static int ipv8_create(struct net *net, struct socket *sock, int proto, int kern)
{
	struct sock *sk;

	if (sock->type == SOCK_STREAM)
		return ipv8_tcp_create(net, sock, proto, kern);

	if (sock->type == SOCK_DGRAM) {
		if (proto != 0 && proto != IPPROTO_UDP)
			return -EPROTONOSUPPORT;
		proto = IPPROTO_UDP;
	} else if (sock->type == SOCK_RAW) {
		if (!ns_capable(net->user_ns, CAP_NET_RAW))
			return -EPERM;
		if (proto < 0 || proto > 255)
			return -EPROTONOSUPPORT;
	} else {
		return -ESOCKTNOSUPPORT;
	}
	sk = sk_alloc(net, AF_INET8, GFP_KERNEL, &ipv8_proto, kern);
	if (!sk)
		return -ENOMEM;
	sock_init_data(sock, sk);
	sk->sk_protocol = (u16)proto;
	sock->ops = &ipv8_dgram_ops;
	spin_lock_bh(&ipv8_sock_lock);
	list_add_tail(&ipv8_sk(sk)->node, &ipv8_sock_list);
	spin_unlock_bh(&ipv8_sock_lock);
	return 0;
}

static int ipv8_release(struct socket *sock)
{
	struct sock *sk = sock->sk;

	if (!sk)
		return 0;

	spin_lock_bh(&ipv8_sock_lock);
	list_del_init(&ipv8_sk(sk)->node);
	spin_unlock_bh(&ipv8_sock_lock);

	sock_orphan(sk);
	sock->sk = NULL;
	skb_queue_purge(&sk->sk_receive_queue);
	sock_put(sk);
	return 0;
}

static int ipv8_bind(struct socket *sock, ipv8_sockaddr_t *a, int len)
{
	DECLARE_SOCKADDR(struct sockaddr_in8 *, sin8, a);
	struct sock *sk = sock->sk;
	struct ipv8_sock *isk = ipv8_sk(sk);
	bool local;
	__be16 port;
	int err = 0;
	if (len < (int)sizeof(*sin8))
		return -EINVAL;
	if (sin8->sin8_family != AF_INET8)
		return -EAFNOSUPPORT;
	/* Privileged ports need CAP_NET_BIND_SERVICE, like AF_INET. */
	if (sin8->sin8_port && ntohs(sin8->sin8_port) < 1024 &&
	    !ns_capable(sock_net(sk)->user_ns, CAP_NET_BIND_SERVICE))
		return -EACCES;
	/*
	 * Binding a locator that is not configured on this host would let an
	 * unprivileged process impersonate another node's address.
	 */
	if (sin8->sin8_rn || sin8->sin8_la) {
		rcu_read_lock();
		local = ipv8_addr_is_local(sock_net(sk), sin8->sin8_rn,
					   sin8->sin8_la, -1);
		rcu_read_unlock();
		if (!local &&
		    !ns_capable(sock_net(sk)->user_ns, CAP_NET_ADMIN))
			return -EADDRNOTAVAIL;
	}
	lock_sock(sk);
	spin_lock_bh(&ipv8_sock_lock);
	if (sk->sk_type == SOCK_RAW) {
		isk->bind_port = sin8->sin8_port;
		isk->bind_rn = sin8->sin8_rn;
		isk->bind_la = sin8->sin8_la;
	} else {
		port = sin8->sin8_port ?
			sin8->sin8_port :
			ipv8_new_port_locked(sk, sin8->sin8_rn, sin8->sin8_la);
		if (!port || (sin8->sin8_port &&
			      ipv8_busy_locked(sk, port, sin8->sin8_rn,
					       sin8->sin8_la))) {
			err = -EADDRINUSE;
		} else {
			isk->bind_port = port;
			isk->bind_rn = sin8->sin8_rn;
			isk->bind_la = sin8->sin8_la;
		}
	}
	spin_unlock_bh(&ipv8_sock_lock);
	release_sock(sk);
	return err;
}

static int ipv8_connect(struct socket *sock, ipv8_sockaddr_t *a,
			int len, int flags)
{
	DECLARE_SOCKADDR(struct sockaddr_in8 *, sin8, a);
	struct sock *sk = sock->sk;
	struct ipv8_sock *isk = ipv8_sk(sk);
	if (len < (int)sizeof(*sin8))
		return -EINVAL;
	if (sin8->sin8_family != AF_INET8)
		return -EAFNOSUPPORT;
	if (sk->sk_type == SOCK_DGRAM && !sin8->sin8_port)
		return -EINVAL;
	lock_sock(sk);
	isk->peer_rn = sin8->sin8_rn;
	isk->peer_la = sin8->sin8_la;
	isk->peer_port = sin8->sin8_port;
	isk->connected = true;
	release_sock(sk);
	return 0;
}

static int ipv8_getname(struct socket *sock, struct sockaddr *a, int peer)
{
	DECLARE_SOCKADDR(struct sockaddr_in8 *, sin8, a);
	struct ipv8_sock *isk = ipv8_sk(sock->sk);
	if (peer) {
		if (!isk->connected)
			return -ENOTCONN;
		sin8->sin8_rn = isk->peer_rn;
		sin8->sin8_la = isk->peer_la;
		sin8->sin8_port = isk->peer_port;
	} else {
		sin8->sin8_rn = isk->bind_rn;
		sin8->sin8_la = isk->bind_la;
		sin8->sin8_port = isk->bind_port;
	}
	sin8->sin8_family = AF_INET8;
	memset(sin8->sin8_zero, 0, sizeof(sin8->sin8_zero));
	return sizeof(*sin8);
}

static int ipv8_sendmsg(struct socket *sock, struct msghdr *msg, size_t len)
{
	DECLARE_SOCKADDR(struct sockaddr_in8 *, sin8, msg->msg_name);
	struct sock *sk = sock->sk;
	struct ipv8_sock *isk = ipv8_sk(sk);
	struct ipv8_route *rt;
	struct sk_buff *skb;
	struct udphdr *uh;
	bool is_raw = (sk->sk_type == SOCK_RAW);
	size_t l4_hdr = is_raw ? 0 : sizeof(struct udphdr);
	__be32 drn = 0, dla = 0, srn = 0, sla = 0, tun = 0, nexthop_la = 0;
	__be16 dport = 0;
	u8 proto;
	int mode = 0, oif = 0, err;

	if (msg->msg_name && msg->msg_namelen < (int)sizeof(*sin8))
		return -EINVAL;
	if (len > 0xFFFFu - IPV8_MIN_HDR_LEN - l4_hdr)
		return -EMSGSIZE;
	if (sin8) {
		if (sin8->sin8_family != AF_INET8 ||
		    (!is_raw && !sin8->sin8_port))
			return sin8->sin8_family != AF_INET8 ?
				-EAFNOSUPPORT : -EINVAL;
		drn = sin8->sin8_rn;
		dla = sin8->sin8_la;
		dport = sin8->sin8_port;
	} else if (isk->connected) {
		drn = isk->peer_rn;
		dla = isk->peer_la;
		dport = isk->peer_port;
	} else {
		return -EDESTADDRREQ;
	}

	lock_sock(sk);
	if (!is_raw && !isk->bind_port) {
		spin_lock_bh(&ipv8_sock_lock);
		isk->bind_port = ipv8_new_port_locked(sk, isk->bind_rn,
						      isk->bind_la);
		spin_unlock_bh(&ipv8_sock_lock);
		if (!isk->bind_port) {
			release_sock(sk);
			return -EAGAIN;
		}
	}
	rcu_read_lock();
	rt = ipv8_fib_lookup(sock_net(sk), drn, dla);
	if (!rt) {
		rcu_read_unlock();
		release_sock(sk);
		return -ENETUNREACH;
	}
	mode = rt->fwd_mode;
	oif = rt->oif;
	tun = rt->tunnel_v4_dst;
	nexthop_la = rt->gw_la ? rt->gw_la : dla;
	rcu_read_unlock();

	if (tun &&
	    len > 0xFFFFu - sizeof(struct iphdr) - IPV8_MIN_HDR_LEN - l4_hdr) {
		release_sock(sk);
		return -EMSGSIZE;
	}

	skb = sock_alloc_send_skb(sk, LL_MAX_HEADER + sizeof(struct iphdr) +
				  IPV8_MIN_HDR_LEN + l4_hdr + len,
				  msg->msg_flags & MSG_DONTWAIT, &err);
	if (!skb) {
		release_sock(sk);
		return err ? err : -ENOBUFS;
	}
	skb_reserve(skb, LL_MAX_HEADER + sizeof(struct iphdr));
	skb->protocol = htons(ETH_P_IPV8);

	if (isk->bind_rn || isk->bind_la) {
		srn = isk->bind_rn;
		sla = isk->bind_la;
	} else {
		srn = 0;
		sla = 0;
		rcu_read_lock();
		ipv8_addr_pick_src(sock_net(sk), &srn, &sla, oif);
		rcu_read_unlock();
	}
	proto = is_raw ?
		(sk->sk_protocol ? (u8)sk->sk_protocol : IPPROTO_RAW) :
		IPPROTO_UDP;
	ipv8_build_hdr(skb_put(skb, IPV8_MIN_HDR_LEN),
		       srn, sla, drn, dla, 64, proto, 0,
		       (u16)(IPV8_MIN_IP4_LEN + l4_hdr + len));

	if (!is_raw) {
		uh = (struct udphdr *)skb_put(skb, sizeof(*uh));
		uh->source = isk->bind_port;
		uh->dest = dport;
		uh->len = htons(sizeof(*uh) + len);
		uh->check = 0;
	} else {
		uh = NULL;
	}

	if (len && memcpy_from_msg(skb_put(skb, len), msg, len)) {
		kfree_skb(skb);
		release_sock(sk);
		return -EFAULT;
	}
	if (uh) {
		uh->check = ipv8_l4_csum(srn, sla, drn, dla, IPPROTO_UDP,
					 sizeof(*uh) + len, skb,
					 IPV8_MIN_HDR_LEN);
		if (!uh->check)
			uh->check = CSUM_MANGLED_0;
	}
	err = ipv8_sock_xmit_skb(sock_net(sk), skb, drn, (u8)mode, oif, tun,
				 nexthop_la);
	release_sock(sk);
	return err < 0 ? err : (int)len;
}

static int ipv8_recvmsg(struct socket *sock, struct msghdr *msg, size_t len,
			int flags)
{
	struct sock *sk = sock->sk;
	struct sk_buff *skb;
	int copied, orig_len, err;

	skb = skb_recv_datagram(sk, flags, &err);
	if (!skb)
		return err ? err : -EINVAL;
	orig_len = (int)skb->len;
	copied = min_t(size_t, skb->len, len);
	err = skb_copy_datagram_msg(skb, 0, msg, copied);
	if (!err && msg->msg_name) {
		DECLARE_SOCKADDR(struct sockaddr_in8 *, sin8, msg->msg_name);
		struct ipv8_skb_cb *cb = IPV8_CB(skb);

		sin8->sin8_family = AF_INET8;
		sin8->sin8_port = cb->sport;
		sin8->sin8_rn = cb->saddr_rn;
		sin8->sin8_la = cb->saddr_la;
		memset(sin8->sin8_zero, 0, sizeof(sin8->sin8_zero));
		msg->msg_namelen = sizeof(*sin8);
	}
	skb_free_datagram(sk, skb);
	if (err)
		return err;
	return (flags & MSG_TRUNC) ? orig_len : copied;
}

static __poll_t ipv8_poll(struct file *file, struct socket *sock,
			  struct poll_table_struct *wait)
{
	return datagram_poll(file, sock, wait);
}

static int ipv8_setsockopt(struct socket *sock, int level, int optname,
			   sockptr_t optval, unsigned int optlen)
{
	return -ENOPROTOOPT;
}

static int ipv8_getsockopt(struct socket *sock, int level, int optname,
			   char __user *optval, int __user *optlen)
{
	return -ENOPROTOOPT;
}

static const struct proto_ops ipv8_dgram_ops = {
	.family = AF_INET8,
	.owner = THIS_MODULE,
	.release = ipv8_release,
	.bind = ipv8_bind,
	.connect = ipv8_connect,
	.getname = ipv8_getname,
	.poll = ipv8_poll,
	.ioctl = sock_no_ioctl,
	.listen = sock_no_listen,
	.shutdown = sock_no_shutdown,
	.setsockopt = ipv8_setsockopt,
	.getsockopt = ipv8_getsockopt,
	.sendmsg = ipv8_sendmsg,
	.recvmsg = ipv8_recvmsg,
	.mmap = sock_no_mmap,
	.socketpair = sock_no_socketpair,
	.accept = sock_no_accept,
};

static const struct net_proto_family ipv8_family = {
	.family = AF_INET8,
	.create = ipv8_create,
	.owner = THIS_MODULE,
};

static struct ipv8_sock *ipv8_sock_find(struct net *net, __be16 port,
					__be32 rn, __be32 la,
					__be32 srn, __be32 sla, __be16 sport)
{
	struct ipv8_sock *isk, *best = NULL;

	list_for_each_entry(isk, &ipv8_sock_list, node) {
		if (isk->sk.sk_type != SOCK_DGRAM ||
		    sock_net(&isk->sk) != net || isk->bind_port != port)
			continue;
		if (isk->bind_rn && isk->bind_rn != rn)
			continue;
		if (isk->bind_la && isk->bind_la != la)
			continue;
		if (isk->connected &&
		    (isk->peer_rn != srn || isk->peer_la != sla ||
		     (isk->peer_port && isk->peer_port != sport)))
			continue;
		if (isk->bind_rn && isk->bind_la)
			return isk;
		if (!best)
			best = isk;
	}
	return best;
}

static void ipv8_raw_deliver(struct net *net, struct sk_buff *skb,
			     const struct ipv8_shim *shim,
			     const struct iphdr *ip4)
{
	struct ipv8_sock *isk;

	spin_lock_bh(&ipv8_sock_lock);
	list_for_each_entry(isk, &ipv8_sock_list, node) {
		struct sk_buff *cskb;
		struct ipv8_skb_cb *cb;
		bool local;

		if (isk->sk.sk_type != SOCK_RAW || sock_net(&isk->sk) != net)
			continue;
		if (isk->sk.sk_protocol && isk->sk.sk_protocol != ip4->protocol)
			continue;
		if (isk->bind_rn && isk->bind_rn != shim->daddr_rn)
			continue;
		if (isk->bind_la && isk->bind_la != ip4->daddr)
			continue;
		if (isk->connected &&
		    (isk->peer_rn != shim->saddr_rn ||
		     isk->peer_la != ip4->saddr))
			continue;
		if (!isk->bind_rn && !isk->bind_la && ipv8_addr_count(net) > 0) {
			rcu_read_lock();
			local = ipv8_addr_is_local(net, shim->daddr_rn,
						   ip4->daddr, -1);
			rcu_read_unlock();
			if (!local)
				continue;
		}
		cskb = skb_clone(skb, GFP_ATOMIC);
		if (!cskb)
			continue;
		cb = IPV8_CB(cskb);
		cb->saddr_rn = shim->saddr_rn;
		cb->saddr_la = ip4->saddr;
		cb->sport = 0;
		skb_dst_drop(cskb);
		if (sock_queue_rcv_skb(&isk->sk, cskb))
			kfree_skb(cskb);
	}
	spin_unlock_bh(&ipv8_sock_lock);
}

static int ipv8_udp_local_in_finish(struct net *net, struct sock *sk_unused,
				    struct sk_buff *skb)
{
	const struct ipv8_shim *shim;
	const struct iphdr *ip4;
	struct udphdr *uh;
	struct ipv8_sock *isk;
	struct sock *sk = NULL;
	unsigned int hlen;
	int err;

	(void)sk_unused;
	skb_reset_network_header(skb);
	shim = ipv8_shim_hdr(skb);
	ip4 = ipv8_inner_ip4(skb);
	hlen = IPV8_SHIM_LEN + ip4->ihl * 4;
	uh = (struct udphdr *)(skb->data + hlen);

	spin_lock_bh(&ipv8_sock_lock);
	isk = ipv8_sock_find(net, uh->dest, shim->daddr_rn, ip4->daddr,
			     shim->saddr_rn, ip4->saddr, uh->source);
	if (isk && !isk->bind_rn && !isk->bind_la && ipv8_addr_count(net) > 0) {
		bool local;

		rcu_read_lock();
		local = ipv8_addr_is_local(net, shim->daddr_rn, ip4->daddr, -1);
		rcu_read_unlock();
		if (!local)
			isk = NULL;
	}
	if (isk) {
		struct ipv8_skb_cb *cb = IPV8_CB(skb);

		cb->saddr_rn = shim->saddr_rn;
		cb->saddr_la = ip4->saddr;
		cb->sport = uh->source;
		sk = &isk->sk;
		sock_hold(sk);
	}
	spin_unlock_bh(&ipv8_sock_lock);

	if (!sk) {
		kfree_skb(skb);
		return 0;
	}

	skb_pull(skb, hlen + sizeof(*uh));
	skb_dst_drop(skb);
	err = sock_queue_rcv_skb(sk, skb);
	if (err)
		kfree_skb(skb);
	sock_put(sk);
	return 0;
}

int ipv8_sock_rcv(struct net *net, struct sk_buff *skb,
		  const struct ipv8_shim *shim, const struct iphdr *ip4,
		  unsigned int hlen)
{
	struct udphdr *uh;
	struct ipv8_sock *isk;
	unsigned int ulen;
	bool local, matched;

	ipv8_raw_deliver(net, skb, shim, ip4);

	if (ip4->protocol == IPPROTO_TCP)
		return ipv8_tcp_rcv(net, skb, shim, ip4, hlen);

	if (ip4->protocol != IPPROTO_UDP)
		return 1;
	if (!pskb_may_pull(skb, hlen + sizeof(struct udphdr)))
		return 1;
	shim = ipv8_shim_hdr(skb);
	ip4 = ipv8_inner_ip4(skb);
	uh = (struct udphdr *)(skb->data + hlen);
	ulen = ntohs(uh->len);
	if (ulen < sizeof(*uh) || ulen > skb->len - hlen)
		return 1;
	if (uh->check &&
	    ipv8_l4_csum(shim->saddr_rn, ip4->saddr, shim->daddr_rn,
			 ip4->daddr, IPPROTO_UDP, ulen, skb, hlen))
		return 1;

	spin_lock_bh(&ipv8_sock_lock);
	isk = ipv8_sock_find(net, uh->dest, shim->daddr_rn, ip4->daddr,
			     shim->saddr_rn, ip4->saddr, uh->source);
	if (isk && !isk->bind_rn && !isk->bind_la && ipv8_addr_count(net) > 0) {
		rcu_read_lock();
		local = ipv8_addr_is_local(net, shim->daddr_rn, ip4->daddr, -1);
		rcu_read_unlock();
		if (!local)
			isk = NULL;
	}
	matched = (isk != NULL);
	spin_unlock_bh(&ipv8_sock_lock);
	if (!matched)
		return 1;

	skb_set_network_header(skb, IPV8_SHIM_LEN);
	NF_HOOK(NFPROTO_IPV4, NF_INET_LOCAL_IN, net, NULL, skb, skb->dev, NULL,
		ipv8_udp_local_in_finish);
	return 0;
}

int ipv8_sock_init(void)
{
	int err;

	BUILD_BUG_ON(sizeof(struct ipv8_skb_cb) > sizeof(((struct sk_buff *)0)->cb));

	err = ipv8_tcp_init();
	if (err)
		return err;

	err = proto_register(&ipv8_proto, 1);
	if (err) {
		ipv8_tcp_exit();
		return err;
	}
	err = sock_register(&ipv8_family);
	if (err) {
		proto_unregister(&ipv8_proto);
		ipv8_tcp_exit();
		return err;
	}
	return 0;
}

void ipv8_sock_exit(void)
{
	sock_unregister(AF_INET8);
	proto_unregister(&ipv8_proto);
	ipv8_tcp_exit();
}
