// SPDX-License-Identifier: GPL-2.0
/* SOCK_STREAM (TCP over AF_INET8) for IPv8 (draft-thain-ipv8-04). */
#include <linux/module.h>
#include <linux/net.h>
#include <linux/skbuff.h>
#include <linux/ip.h>
#include <linux/tcp.h>
#include <linux/random.h>
#include <linux/timer.h>
#include <linux/capability.h>
#include <linux/poll.h>
#include <linux/sockios.h>
#include <asm/ioctls.h>
#include <net/sock.h>
#include <net/tcp.h>
#include <net/tcp_states.h>
#include <net/net_namespace.h>
#include <uapi/linux/ipv8.h>
#include "ipv8_internal.h"

#define IPV8_TCP_DEF_MSS	1460u
#define IPV8_TCP_DEF_WND	65535u
#define IPV8_TCP_RTO_MS		250u
#define IPV8_TCP_MAX_RTX	6u

struct ipv8_tcp_rtx_cb {
	u32 seq;
	u32 end_seq;
	bool fin;
};

#define IPV8_RTX_CB(s) ((struct ipv8_tcp_rtx_cb *)(s)->cb)
#define IPV8_TCP_OFO_MAX	16u

struct ipv8_tcp_sock {
	struct sock sk;
	struct list_head node;
	__be32 bind_rn, bind_la;
	__be32 peer_rn, peer_la;
	__be16 bind_port, peer_port;
	bool connected;

	u32 snd_una;
	u32 snd_nxt;
	u32 snd_wnd;
	u32 rcv_nxt;
	u32 rcv_wnd;
	u16 mss;
	u8 rtx_count;
	u8 dup_acks;
	bool nodelay;

	struct list_head accept_q;
	struct list_head accept_node;
	struct ipv8_tcp_sock *parent;
	int accept_q_len;

	struct sk_buff_head rtx_queue;
	struct sk_buff_head ofo_queue;
	struct timer_list rtx_timer;
};

#define ipv8_tsk(s) ((struct ipv8_tcp_sock *)(s))

static LIST_HEAD(ipv8_tcp_list);
static DEFINE_SPINLOCK(ipv8_tcp_lock);

static int ipv8_tcp_backlog_rcv(struct sock *sk, struct sk_buff *skb);

static struct proto ipv8_tcp_proto = {
	.name		= "IPV8_TCP",
	.owner		= THIS_MODULE,
	.obj_size	= sizeof(struct ipv8_tcp_sock),
	.backlog_rcv	= ipv8_tcp_backlog_rcv,
};

static const struct proto_ops ipv8_stream_ops;

static inline bool seq_before(u32 a, u32 b)
{
	return (s32)(a - b) < 0;
}

static inline bool seq_after(u32 a, u32 b)
{
	return (s32)(b - a) < 0;
}

static bool ipv8_tcp_port_busy_locked(struct sock *sk, __be16 port,
				      __be32 rn, __be32 la)
{
	struct ipv8_tcp_sock *o;

	list_for_each_entry(o, &ipv8_tcp_list, node) {
		if (&o->sk == sk || sock_net(&o->sk) != sock_net(sk))
			continue;
		if (o->bind_port != port)
			continue;
		if (o->sk.sk_state != TCP_LISTEN && o->connected)
			continue;
		if ((rn && o->bind_rn && o->bind_rn != rn) ||
		    (la && o->bind_la && o->bind_la != la))
			continue;
		return true;
	}
	return false;
}

static __be16 ipv8_tcp_new_port_locked(struct sock *sk, __be32 rn, __be32 la)
{
	static u32 next = 32768;
	u32 tries;

	for (tries = 0; tries <= 60999u - 32768u; tries++) {
		u32 p = next++;
		__be16 port = htons((u16)p);

		if (next > 60999u)
			next = 32768u;
		if (!ipv8_tcp_port_busy_locked(sk, port, rn, la))
			return port;
	}
	return 0;
}

static int ipv8_tcp_route_out(struct net *net, __be32 drn, __be32 dla,
			      u8 *mode, int *oif, __be32 *tun,
			      __be32 *nexthop_la)
{
	struct ipv8_route *rt;

	rcu_read_lock();
	rt = ipv8_fib_lookup(net, drn, dla);
	if (!rt) {
		rcu_read_unlock();
		return -ENETUNREACH;
	}
	*mode = rt->fwd_mode;
	*oif = rt->oif;
	*tun = rt->tunnel_v4_dst;
	*nexthop_la = rt->gw_la ? rt->gw_la : dla;
	rcu_read_unlock();
	return 0;
}

static int ipv8_tcp_send_seg(struct sock *sk, u8 tcp_flags, u32 seq,
			     u32 ack_seq, const void *payload, size_t plen,
			     bool save_rtx)
{
	struct ipv8_tcp_sock *isk = ipv8_tsk(sk);
	struct net *net = sock_net(sk);
	struct ipv8_route *rt;
	struct sk_buff *skb;
	struct tcphdr *th;
	u8 mode;
	int oif, err;
	__be32 tun, nexthop_la;
	size_t tcp_hlen = sizeof(struct tcphdr);
	bool send_mss = (tcp_flags & TCPHDR_SYN) != 0;

	if (send_mss)
		tcp_hlen += 4;

	rcu_read_lock();
	rt = ipv8_fib_lookup(net, isk->peer_rn, isk->peer_la);
	if (!rt) {
		rcu_read_unlock();
		return -ENETUNREACH;
	}
	mode = rt->fwd_mode;
	oif = rt->oif;
	tun = rt->tunnel_v4_dst;
	nexthop_la = rt->gw_la ? rt->gw_la : isk->peer_la;
	rcu_read_unlock();

	skb = alloc_skb(LL_MAX_HEADER + sizeof(struct iphdr) +
			IPV8_MIN_HDR_LEN + tcp_hlen + plen, GFP_ATOMIC);
	if (!skb)
		return -ENOBUFS;

	skb_reserve(skb, LL_MAX_HEADER + sizeof(struct iphdr));
	skb->protocol = htons(ETH_P_IPV8);

	ipv8_build_hdr(skb_put(skb, IPV8_MIN_HDR_LEN),
		       isk->bind_rn, isk->bind_la,
		       isk->peer_rn, isk->peer_la, 64, IPPROTO_TCP, 0,
		       (u16)(IPV8_MIN_IP4_LEN + tcp_hlen + plen));

	th = (struct tcphdr *)skb_put(skb, tcp_hlen);
	memset(th, 0, tcp_hlen);
	th->source = isk->bind_port;
	th->dest = isk->peer_port;
	th->seq = htonl(seq);
	th->ack_seq = htonl(ack_seq);
	th->doff = (u16)(tcp_hlen >> 2);
	((u8 *)th)[13] = tcp_flags;
	th->window = htons((u16)isk->rcv_wnd);

	if (send_mss) {
		u8 *opt = (u8 *)th + sizeof(struct tcphdr);

		opt[0] = 2;
		opt[1] = 4;
		opt[2] = (u8)(isk->mss >> 8);
		opt[3] = (u8)(isk->mss & 0xff);
	}

	if (plen > 0)
		memcpy(skb_put(skb, plen), payload, plen);

	th->check = ipv8_l4_csum(isk->bind_rn, isk->bind_la,
				 isk->peer_rn, isk->peer_la,
				 IPPROTO_TCP, (unsigned int)(tcp_hlen + plen),
				 skb, IPV8_MIN_HDR_LEN);

	if (save_rtx) {
		struct sk_buff *rskb = skb_copy(skb, GFP_ATOMIC);

		if (rskb) {
			u32 seg_len = (u32)plen;

			if (tcp_flags & TCPHDR_SYN)
				seg_len++;
			if (tcp_flags & TCPHDR_FIN)
				seg_len++;
			IPV8_RTX_CB(rskb)->seq = seq;
			IPV8_RTX_CB(rskb)->end_seq = seq + seg_len;
			skb_queue_tail(&isk->rtx_queue, rskb);
			if (!timer_pending(&isk->rtx_timer))
				mod_timer(&isk->rtx_timer,
					  jiffies + msecs_to_jiffies(IPV8_TCP_RTO_MS));
		}
	}

	err = ipv8_sock_xmit_skb(net, skb, isk->peer_rn, mode, oif, tun,
				 nexthop_la);
	return err < 0 ? err : 0;
}

static void ipv8_tcp_send_rst(struct net *net, __be32 srn, __be32 sla,
			      __be16 sport, __be32 drn, __be32 dla,
			      __be16 dport, u32 seq, u32 ack_seq, bool ack)
{
	struct sk_buff *skb;
	struct tcphdr *th;
	u8 mode;
	int oif;
	__be32 tun, nexthop_la;

	if (ipv8_tcp_route_out(net, drn, dla, &mode, &oif, &tun, &nexthop_la))
		return;

	skb = alloc_skb(LL_MAX_HEADER + sizeof(struct iphdr) +
			IPV8_MIN_HDR_LEN + sizeof(struct tcphdr), GFP_ATOMIC);
	if (!skb)
		return;

	skb_reserve(skb, LL_MAX_HEADER + sizeof(struct iphdr));
	skb->protocol = htons(ETH_P_IPV8);

	ipv8_build_hdr(skb_put(skb, IPV8_MIN_HDR_LEN),
		       srn, sla, drn, dla, 64, IPPROTO_TCP, 0,
		       (u16)(IPV8_MIN_IP4_LEN + sizeof(struct tcphdr)));

	th = (struct tcphdr *)skb_put(skb, sizeof(struct tcphdr));
	memset(th, 0, sizeof(*th));
	th->source = sport;
	th->dest = dport;
	th->seq = htonl(seq);
	th->ack_seq = htonl(ack_seq);
	th->doff = sizeof(*th) >> 2;
	((u8 *)th)[13] = TCPHDR_RST | (ack ? TCPHDR_ACK : 0);
	th->check = ipv8_l4_csum(srn, sla, drn, dla, IPPROTO_TCP,
				 sizeof(*th), skb, IPV8_MIN_HDR_LEN);

	ipv8_sock_xmit_skb(net, skb, drn, mode, oif, tun, nexthop_la);
}

static void ipv8_tcp_rtx_timer(struct timer_list *t)
{
	struct ipv8_tcp_sock *isk = ipv8_from_timer(isk, t, rtx_timer);
	struct sock *sk = &isk->sk;
	struct sk_buff *head, *copy;
	struct net *net = sock_net(sk);
	u8 mode;
	int oif;
	__be32 tun, nexthop_la;

	bh_lock_sock(sk);
	if (sock_flag(sk, SOCK_DEAD) || sk->sk_state == TCP_CLOSE)
		goto out_unlock;

	if (sock_owned_by_user(sk)) {
		mod_timer(&isk->rtx_timer, jiffies + msecs_to_jiffies(20));
		goto out_unlock;
	}

	head = skb_peek(&isk->rtx_queue);
	if (!head)
		goto out_unlock;

	if (isk->rtx_count >= IPV8_TCP_MAX_RTX) {
		skb_queue_purge(&isk->rtx_queue);
		sk->sk_err = ETIMEDOUT;
		sk->sk_state = TCP_CLOSE;
		sk->sk_shutdown = SHUTDOWN_MASK;
		sk->sk_error_report(sk);
		sk->sk_state_change(sk);
		goto out_unlock;
	}

	if (!ipv8_tcp_route_out(net, isk->peer_rn, isk->peer_la,
				&mode, &oif, &tun, &nexthop_la)) {
		copy = skb_copy(head, GFP_ATOMIC);
		if (copy)
			ipv8_sock_xmit_skb(net, copy, isk->peer_rn, mode, oif,
					   tun, nexthop_la);
	}

	isk->rtx_count++;
	mod_timer(&isk->rtx_timer,
		  jiffies + msecs_to_jiffies(IPV8_TCP_RTO_MS << min_t(u8, isk->rtx_count, 4)));

out_unlock:
	bh_unlock_sock(sk);
}

static void ipv8_tcp_init_sock(struct sock *sk)
{
	struct ipv8_tcp_sock *isk = ipv8_tsk(sk);

	sk->sk_state = TCP_CLOSE;
	sk->sk_protocol = IPPROTO_TCP;
	sk->sk_backlog_rcv = ipv8_tcp_backlog_rcv;
	isk->rcv_wnd = IPV8_TCP_DEF_WND;
	isk->snd_wnd = IPV8_TCP_DEF_WND;
	isk->mss = IPV8_TCP_DEF_MSS;
	INIT_LIST_HEAD(&isk->accept_q);
	INIT_LIST_HEAD(&isk->accept_node);
	skb_queue_head_init(&isk->rtx_queue);
	skb_queue_head_init(&isk->ofo_queue);
	timer_setup(&isk->rtx_timer, ipv8_tcp_rtx_timer, 0);
}

int ipv8_tcp_create(struct net *net, struct socket *sock, int proto, int kern)
{
	struct sock *sk;

	if (proto != 0 && proto != IPPROTO_TCP)
		return -EPROTONOSUPPORT;

	sk = sk_alloc(net, AF_INET8, GFP_KERNEL, &ipv8_tcp_proto, kern);
	if (!sk)
		return -ENOMEM;

	sock_init_data(sock, sk);
	ipv8_tcp_init_sock(sk);
	sock->ops = &ipv8_stream_ops;

	spin_lock_bh(&ipv8_tcp_lock);
	list_add_tail(&ipv8_tsk(sk)->node, &ipv8_tcp_list);
	spin_unlock_bh(&ipv8_tcp_lock);
	return 0;
}

static int ipv8_tcp_release(struct socket *sock)
{
	struct sock *sk = sock->sk;
	struct ipv8_tcp_sock *isk, *child, *tmp;

	if (!sk)
		return 0;

	isk = ipv8_tsk(sk);
	lock_sock(sk);

	if (sk->sk_state == TCP_LISTEN) {
		LIST_HEAD(dead_q);
		struct ipv8_tcp_sock *iter;

		spin_lock_bh(&ipv8_tcp_lock);
		list_splice_init(&isk->accept_q, &dead_q);
		isk->accept_q_len = 0;
		list_for_each_entry(iter, &ipv8_tcp_list, node) {
			if (iter->parent == isk)
				iter->parent = NULL;
		}
		spin_unlock_bh(&ipv8_tcp_lock);

		list_for_each_entry_safe(child, tmp, &dead_q, accept_node) {
			list_del_init(&child->accept_node);
			spin_lock_bh(&ipv8_tcp_lock);
			list_del_init(&child->node);
			spin_unlock_bh(&ipv8_tcp_lock);
			sock_orphan(&child->sk);
			ipv8_timer_delete_sync(&child->rtx_timer);
			skb_queue_purge(&child->rtx_queue);
			skb_queue_purge(&child->ofo_queue);
			skb_queue_purge(&child->sk.sk_receive_queue);
			sock_put(&child->sk);
		}
	} else if ((sk->sk_state == TCP_ESTABLISHED ||
		    sk->sk_state == TCP_CLOSE_WAIT) &&
		   !(sk->sk_shutdown & SEND_SHUTDOWN)) {
		sk->sk_shutdown |= SEND_SHUTDOWN;
		ipv8_tcp_send_seg(sk, TCPHDR_FIN | TCPHDR_ACK,
				  isk->snd_nxt++, isk->rcv_nxt,
				  NULL, 0, true);
		sk->sk_state = (sk->sk_state == TCP_ESTABLISHED) ?
			TCP_FIN_WAIT1 : TCP_LAST_ACK;
	}

	spin_lock_bh(&ipv8_tcp_lock);
	list_del_init(&isk->node);
	spin_unlock_bh(&ipv8_tcp_lock);

	sock_orphan(sk);
	sock->sk = NULL;
	release_sock(sk);

	ipv8_timer_delete_sync(&isk->rtx_timer);
	skb_queue_purge(&isk->rtx_queue);
	skb_queue_purge(&isk->ofo_queue);
	skb_queue_purge(&sk->sk_receive_queue);
	sock_put(sk);
	return 0;
}

static int ipv8_tcp_bind(struct socket *sock, ipv8_sockaddr_t *a, int len)
{
	DECLARE_SOCKADDR(struct sockaddr_in8 *, sin8, a);
	struct sock *sk = sock->sk;
	struct ipv8_tcp_sock *isk = ipv8_tsk(sk);
	__be16 port;
	int err = 0;

	if (len < (int)sizeof(*sin8))
		return -EINVAL;
	if (sin8->sin8_family != AF_INET8)
		return -EAFNOSUPPORT;
	if (sin8->sin8_port && ntohs(sin8->sin8_port) < 1024 &&
	    !ns_capable(sock_net(sk)->user_ns, CAP_NET_BIND_SERVICE))
		return -EACCES;

	if (sin8->sin8_rn || sin8->sin8_la) {
		bool local;

		rcu_read_lock();
		local = ipv8_addr_is_local(sock_net(sk), sin8->sin8_rn,
					   sin8->sin8_la, -1);
		rcu_read_unlock();
		if (!local &&
		    !ns_capable(sock_net(sk)->user_ns, CAP_NET_ADMIN))
			return -EADDRNOTAVAIL;
	}

	lock_sock(sk);
	if (sk->sk_state != TCP_CLOSE || isk->bind_port) {
		release_sock(sk);
		return -EINVAL;
	}

	spin_lock_bh(&ipv8_tcp_lock);
	port = sin8->sin8_port ?
		sin8->sin8_port :
		ipv8_tcp_new_port_locked(sk, sin8->sin8_rn, sin8->sin8_la);
	if (!port || (sin8->sin8_port &&
		      ipv8_tcp_port_busy_locked(sk, port, sin8->sin8_rn,
						sin8->sin8_la))) {
		err = -EADDRINUSE;
	} else {
		isk->bind_port = port;
		isk->bind_rn = sin8->sin8_rn;
		isk->bind_la = sin8->sin8_la;
	}
	spin_unlock_bh(&ipv8_tcp_lock);
	release_sock(sk);
	return err;
}

static int ipv8_tcp_listen(struct socket *sock, int backlog)
{
	struct sock *sk = sock->sk;
	struct ipv8_tcp_sock *isk = ipv8_tsk(sk);

	lock_sock(sk);
	if (sk->sk_state != TCP_CLOSE && sk->sk_state != TCP_LISTEN) {
		release_sock(sk);
		return -EINVAL;
	}
	if (!isk->bind_port) {
		spin_lock_bh(&ipv8_tcp_lock);
		isk->bind_port = ipv8_tcp_new_port_locked(sk, isk->bind_rn,
							  isk->bind_la);
		spin_unlock_bh(&ipv8_tcp_lock);
		if (!isk->bind_port) {
			release_sock(sk);
			return -EADDRINUSE;
		}
	}
	sk->sk_max_ack_backlog = backlog > 0 ? (u32)backlog : 1;
	sk->sk_state = TCP_LISTEN;
	release_sock(sk);
	return 0;
}

IPV8_DEFINE_ACCEPT(ipv8_tcp_accept, sock, newsock, arg)
{
	struct sock *sk = sock->sk;
	struct ipv8_tcp_sock *isk = ipv8_tsk(sk);
	struct ipv8_tcp_sock *child = NULL;
	int flags = ipv8_accept_flags(arg);
	long timeo;
	int err = 0;

	lock_sock(sk);
	if (sk->sk_state != TCP_LISTEN) {
		err = -EINVAL;
		goto out;
	}

	timeo = (flags & O_NONBLOCK) ? 0 : sock_rcvtimeo(sk, 0);
	for (;;) {
		DEFINE_WAIT(wait);

		spin_lock_bh(&ipv8_tcp_lock);
		if (!list_empty(&isk->accept_q)) {
			child = list_first_entry(&isk->accept_q,
						 struct ipv8_tcp_sock,
						 accept_node);
			list_del_init(&child->accept_node);
			child->parent = NULL;
			isk->accept_q_len--;
			spin_unlock_bh(&ipv8_tcp_lock);
			break;
		}
		spin_unlock_bh(&ipv8_tcp_lock);

		if (sk->sk_state != TCP_LISTEN) {
			err = -EINVAL;
			goto out;
		}
		if (!timeo) {
			err = -EAGAIN;
			goto out;
		}
		if (signal_pending(current)) {
			err = -ERESTARTSYS;
			goto out;
		}

		prepare_to_wait_exclusive(sk_sleep(sk), &wait,
					  TASK_INTERRUPTIBLE);
		release_sock(sk);
		timeo = schedule_timeout(timeo);
		lock_sock(sk);
		finish_wait(sk_sleep(sk), &wait);
	}

	sock_graft(&child->sk, newsock);
	newsock->state = SS_CONNECTED;
	newsock->ops = &ipv8_stream_ops;

out:
	release_sock(sk);
	return err;
}

static int ipv8_tcp_connect(struct socket *sock, ipv8_sockaddr_t *a,
			    int len, int flags)
{
	DECLARE_SOCKADDR(struct sockaddr_in8 *, sin8, a);
	struct sock *sk = sock->sk;
	struct ipv8_tcp_sock *isk = ipv8_tsk(sk);
	struct net *net = sock_net(sk);
	u8 mode;
	int oif, err = 0;
	__be32 tun, nexthop_la;
	long timeo;

	if (len < (int)sizeof(*sin8))
		return -EINVAL;
	if (sin8->sin8_family != AF_INET8)
		return -EAFNOSUPPORT;
	if (!sin8->sin8_port)
		return -EINVAL;

	lock_sock(sk);
	if (sk->sk_state == TCP_ESTABLISHED) {
		err = -EISCONN;
		goto out;
	}
	if (sk->sk_state == TCP_SYN_SENT) {
		err = -EALREADY;
		goto out;
	}
	if (sk->sk_state != TCP_CLOSE) {
		err = -EINVAL;
		goto out;
	}

	err = ipv8_tcp_route_out(net, sin8->sin8_rn, sin8->sin8_la,
				 &mode, &oif, &tun, &nexthop_la);
	if (err)
		goto out;

	if (!isk->bind_rn && !isk->bind_la) {
		rcu_read_lock();
		ipv8_addr_pick_src(net, &isk->bind_rn, &isk->bind_la, oif);
		rcu_read_unlock();
	}
	if (!isk->bind_port) {
		spin_lock_bh(&ipv8_tcp_lock);
		isk->bind_port = ipv8_tcp_new_port_locked(sk, isk->bind_rn,
							  isk->bind_la);
		spin_unlock_bh(&ipv8_tcp_lock);
		if (!isk->bind_port) {
			err = -EAGAIN;
			goto out;
		}
	}

	isk->peer_rn = sin8->sin8_rn;
	isk->peer_la = sin8->sin8_la;
	isk->peer_port = sin8->sin8_port;
	isk->connected = true;

	isk->snd_una = get_random_u32();
	isk->snd_nxt = isk->snd_una + 1;
	isk->rcv_nxt = 0;
	sk->sk_state = TCP_SYN_SENT;

	err = ipv8_tcp_send_seg(sk, TCPHDR_SYN, isk->snd_una, 0,
				NULL, 0, true);
	if (err) {
		sk->sk_state = TCP_CLOSE;
		goto out;
	}

	if (flags & O_NONBLOCK) {
		err = -EINPROGRESS;
		goto out;
	}

	timeo = sock_sndtimeo(sk, 0);
	while (sk->sk_state == TCP_SYN_SENT) {
		DEFINE_WAIT(wait);

		if (signal_pending(current)) {
			err = -ERESTARTSYS;
			goto out;
		}
		if (!timeo) {
			err = -ETIMEDOUT;
			goto out;
		}
		prepare_to_wait(sk_sleep(sk), &wait, TASK_INTERRUPTIBLE);
		release_sock(sk);
		timeo = schedule_timeout(timeo);
		lock_sock(sk);
		finish_wait(sk_sleep(sk), &wait);
	}

	if (sk->sk_state != TCP_ESTABLISHED) {
		err = sock_error(sk);
		if (!err)
			err = -ECONNREFUSED;
	} else {
		sock->state = SS_CONNECTED;
	}

out:
	release_sock(sk);
	return err;
}

static int ipv8_tcp_getname(struct socket *sock, struct sockaddr *a, int peer)
{
	DECLARE_SOCKADDR(struct sockaddr_in8 *, sin8, a);
	struct ipv8_tcp_sock *isk = ipv8_tsk(sock->sk);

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

static int ipv8_tcp_sendmsg(struct socket *sock, struct msghdr *msg, size_t len)
{
	struct sock *sk = sock->sk;
	struct ipv8_tcp_sock *isk = ipv8_tsk(sk);
	u8 *kbuf;
	size_t sent = 0;
	int err = 0;

	lock_sock(sk);
	if (sk->sk_state != TCP_ESTABLISHED && sk->sk_state != TCP_CLOSE_WAIT) {
		err = -ENOTCONN;
		goto out;
	}
	if (sk->sk_shutdown & SEND_SHUTDOWN) {
		err = -EPIPE;
		goto out;
	}
	if (len == 0)
		goto out;

	kbuf = kmalloc(min_t(size_t, len, isk->mss), GFP_KERNEL);
	if (!kbuf) {
		err = -ENOMEM;
		goto out;
	}

	while (sent < len) {
		size_t chunk;
		u32 in_flight, avail;
		u8 flags = TCPHDR_ACK;

		in_flight = isk->snd_nxt - isk->snd_una;
		while (in_flight >= isk->snd_wnd) {
			DEFINE_WAIT(wait);
			long timeo;

			if (sk->sk_state != TCP_ESTABLISHED &&
			    sk->sk_state != TCP_CLOSE_WAIT) {
				err = -ENOTCONN;
				goto out_free;
			}
			if (sk->sk_shutdown & SEND_SHUTDOWN) {
				err = -EPIPE;
				goto out_free;
			}
			timeo = sock_sndtimeo(sk, msg->msg_flags & MSG_DONTWAIT);
			if (!timeo) {
				err = -EAGAIN;
				goto out_free;
			}
			if (signal_pending(current)) {
				err = -ERESTARTSYS;
				goto out_free;
			}
			prepare_to_wait(sk_sleep(sk), &wait, TASK_INTERRUPTIBLE);
			release_sock(sk);
			schedule_timeout(min_t(long, timeo, HZ / 4));
			lock_sock(sk);
			finish_wait(sk_sleep(sk), &wait);
			in_flight = isk->snd_nxt - isk->snd_una;
		}

		avail = isk->snd_wnd - in_flight;
		chunk = min_t(size_t, len - sent, isk->mss);
		if (chunk > avail)
			chunk = avail;

		if (copy_from_iter(kbuf, chunk, &msg->msg_iter) != chunk) {
			err = -EFAULT;
			break;
		}
		if (sent + chunk == len)
			flags |= TCPHDR_PSH;

		err = ipv8_tcp_send_seg(sk, flags, isk->snd_nxt, isk->rcv_nxt,
					kbuf, chunk, true);
		if (err)
			break;

		isk->snd_nxt += (u32)chunk;
		sent += chunk;
	}

out_free:
	kfree(kbuf);
out:
	release_sock(sk);
	return sent ? (int)sent : err;
}

static int ipv8_tcp_recvmsg(struct socket *sock, struct msghdr *msg, size_t len,
			    int flags)
{
	struct sock *sk = sock->sk;
	int copied = 0;
	long timeo;
	int err = 0;

	if (len == 0)
		return 0;

	lock_sock(sk);
	if (sk->sk_state == TCP_LISTEN) {
		release_sock(sk);
		return -ENOTCONN;
	}

	timeo = sock_rcvtimeo(sk, flags & MSG_DONTWAIT);
	for (;;) {
		struct sk_buff *skb;

		while ((skb = skb_peek(&sk->sk_receive_queue)) != NULL) {
			size_t avail = skb->len;
			size_t take = min_t(size_t, avail, len - (size_t)copied);

			if (skb_copy_datagram_msg(skb, 0, msg, take)) {
				err = -EFAULT;
				goto out;
			}
			copied += (int)take;
			if (!(flags & MSG_PEEK)) {
				if (take < avail) {
					skb_pull(skb, (unsigned int)take);
				} else {
					skb_unlink(skb, &sk->sk_receive_queue);
					kfree_skb(skb);
				}
			} else {
				goto out;
			}
			if ((size_t)copied >= len)
				goto out;
		}

		if (copied > 0)
			goto out;
		if (sk->sk_err) {
			err = sock_error(sk);
			goto out;
		}
		if (sk->sk_shutdown & RCV_SHUTDOWN)
			goto out;
		if (sk->sk_state == TCP_CLOSE) {
			err = -ENOTCONN;
			goto out;
		}
		if (!timeo) {
			err = -EAGAIN;
			goto out;
		}
		if (signal_pending(current)) {
			err = -ERESTARTSYS;
			goto out;
		}

		{
			DEFINE_WAIT(wait);

			prepare_to_wait(sk_sleep(sk), &wait,
					TASK_INTERRUPTIBLE);
			release_sock(sk);
			timeo = schedule_timeout(timeo);
			lock_sock(sk);
			finish_wait(sk_sleep(sk), &wait);
		}
	}

out:
	release_sock(sk);
	return copied ? copied : err;
}

static int ipv8_tcp_shutdown(struct socket *sock, int how)
{
	struct sock *sk = sock->sk;
	struct ipv8_tcp_sock *isk = ipv8_tsk(sk);
	int err = 0;

	how++;
	if ((how & ~SHUTDOWN_MASK) || !how)
		return -EINVAL;

	lock_sock(sk);
	if (sk->sk_state == TCP_CLOSE) {
		err = -ENOTCONN;
		goto out;
	}
	sk->sk_shutdown |= (u8)how;
	if ((how & SEND_SHUTDOWN) &&
	    (sk->sk_state == TCP_ESTABLISHED ||
	     sk->sk_state == TCP_CLOSE_WAIT)) {
		ipv8_tcp_send_seg(sk, TCPHDR_FIN | TCPHDR_ACK,
				  isk->snd_nxt++, isk->rcv_nxt,
				  NULL, 0, true);
		sk->sk_state = (sk->sk_state == TCP_ESTABLISHED) ?
			TCP_FIN_WAIT1 : TCP_LAST_ACK;
	}
	sk->sk_state_change(sk);
out:
	release_sock(sk);
	return err;
}

static __poll_t ipv8_tcp_poll(struct file *file, struct socket *sock,
			      struct poll_table_struct *wait)
{
	struct sock *sk = sock->sk;
	struct ipv8_tcp_sock *isk = ipv8_tsk(sk);
	__poll_t mask = 0;

	sock_poll_wait(file, sock, wait);

	if (sk->sk_state == TCP_LISTEN) {
		spin_lock_bh(&ipv8_tcp_lock);
		if (!list_empty(&isk->accept_q))
			mask |= EPOLLIN | EPOLLRDNORM;
		spin_unlock_bh(&ipv8_tcp_lock);
		return mask;
	}

	if (sk->sk_err)
		mask |= EPOLLERR;
	if (sk->sk_shutdown == SHUTDOWN_MASK || sk->sk_state == TCP_CLOSE)
		mask |= EPOLLHUP;
	if (sk->sk_shutdown & RCV_SHUTDOWN)
		mask |= EPOLLIN | EPOLLRDNORM | EPOLLRDHUP;
	if (!skb_queue_empty(&sk->sk_receive_queue))
		mask |= EPOLLIN | EPOLLRDNORM;
	if ((sk->sk_state == TCP_ESTABLISHED ||
	     sk->sk_state == TCP_CLOSE_WAIT) &&
	    !(sk->sk_shutdown & SEND_SHUTDOWN))
		mask |= EPOLLOUT | EPOLLWRNORM;

	return mask;
}

static int ipv8_tcp_ioctl(struct socket *sock, unsigned int cmd,
			  unsigned long arg)
{
	struct sock *sk = sock->sk;
	struct sk_buff *skb;
	int answ = 0;

	if (cmd != SIOCINQ)
		return -ENOIOCTLCMD;
	if (sk->sk_state == TCP_LISTEN)
		return -EINVAL;

	spin_lock_bh(&sk->sk_receive_queue.lock);
	skb_queue_walk(&sk->sk_receive_queue, skb)
		answ += skb->len;
	spin_unlock_bh(&sk->sk_receive_queue.lock);

	return put_user(answ, (int __user *)arg);
}

static int ipv8_tcp_setsockopt(struct socket *sock, int level, int optname,
			       sockptr_t optval, unsigned int optlen)
{
	struct sock *sk = sock->sk;
	struct ipv8_tcp_sock *isk = ipv8_tsk(sk);
	int val;

	if (optlen < sizeof(int))
		return -EINVAL;
	if (copy_from_sockptr(&val, optval, sizeof(int)))
		return -EFAULT;

	if (level == SOL_TCP && optname == TCP_NODELAY) {
		lock_sock(sk);
		isk->nodelay = (val != 0);
		release_sock(sk);
		return 0;
	}
	if (level == SOL_TCP && optname == TCP_MAXSEG) {
		if (val < 68 || val > (int)IPV8_TCP_DEF_MSS)
			return -EINVAL;
		lock_sock(sk);
		isk->mss = (u16)val;
		release_sock(sk);
		return 0;
	}
	if (level == SOL_SOCKET && optname == SO_REUSEADDR) {
		lock_sock(sk);
		sk->sk_reuse = (val != 0) ? SK_CAN_REUSE : SK_NO_REUSE;
		release_sock(sk);
		return 0;
	}
	return -ENOPROTOOPT;
}

static int ipv8_tcp_getsockopt(struct socket *sock, int level, int optname,
			       char __user *optval, int __user *optlen)
{
	struct sock *sk = sock->sk;
	struct ipv8_tcp_sock *isk = ipv8_tsk(sk);
	int len, val;

	if (get_user(len, optlen))
		return -EFAULT;
	if (len < 0)
		return -EINVAL;

	if (level == SOL_TCP && optname == TCP_INFO) {
		struct tcp_info info = { };

		info.tcpi_state = sk->sk_state;
		info.tcpi_snd_mss = isk->mss;
		info.tcpi_rcv_mss = isk->mss;
		info.tcpi_retransmits = isk->rtx_count;
		len = min_t(int, len, (int)sizeof(info));
		if (put_user(len, optlen))
			return -EFAULT;
		if (copy_to_user(optval, &info, len))
			return -EFAULT;
		return 0;
	}

	if (level == SOL_TCP && optname == TCP_NODELAY)
		val = isk->nodelay ? 1 : 0;
	else if (level == SOL_TCP && optname == TCP_MAXSEG)
		val = isk->mss;
	else if (level == SOL_SOCKET && optname == SO_REUSEADDR)
		val = (sk->sk_reuse == SK_CAN_REUSE) ? 1 : 0;
	else
		return -ENOPROTOOPT;

	len = min_t(int, len, (int)sizeof(int));
	if (put_user(len, optlen))
		return -EFAULT;
	if (copy_to_user(optval, &val, len))
		return -EFAULT;
	return 0;
}

static const struct proto_ops ipv8_stream_ops = {
	.family		= AF_INET8,
	.owner		= THIS_MODULE,
	.release	= ipv8_tcp_release,
	.bind		= ipv8_tcp_bind,
	.connect	= ipv8_tcp_connect,
	.socketpair	= sock_no_socketpair,
	.accept		= ipv8_tcp_accept,
	.getname	= ipv8_tcp_getname,
	.poll		= ipv8_tcp_poll,
	.ioctl		= ipv8_tcp_ioctl,
	.listen		= ipv8_tcp_listen,
	.shutdown	= ipv8_tcp_shutdown,
	.setsockopt	= ipv8_tcp_setsockopt,
	.getsockopt	= ipv8_tcp_getsockopt,
	.sendmsg	= ipv8_tcp_sendmsg,
	.recvmsg	= ipv8_tcp_recvmsg,
	.mmap		= sock_no_mmap,
};

static struct ipv8_tcp_sock *ipv8_tcp_lookup_locked(struct net *net,
						    __be32 srn, __be32 sla,
						    __be16 sport, __be32 drn,
						    __be32 dla, __be16 dport)
{
	struct ipv8_tcp_sock *isk, *listener = NULL;

	list_for_each_entry(isk, &ipv8_tcp_list, node) {
		if (sock_net(&isk->sk) != net || isk->bind_port != dport)
			continue;
		if (isk->sk.sk_state == TCP_LISTEN) {
			if (isk->bind_rn && isk->bind_rn != drn)
				continue;
			if (isk->bind_la && isk->bind_la != dla)
				continue;
			if (isk->bind_rn && isk->bind_la)
				listener = isk;
			else if (!listener)
				listener = isk;
			continue;
		}
		if (isk->connected &&
		    isk->peer_rn == srn && isk->peer_la == sla &&
		    isk->peer_port == sport &&
		    (!isk->bind_rn || isk->bind_rn == drn) &&
		    (!isk->bind_la || isk->bind_la == dla))
			return isk;
	}
	return listener;
}

static void ipv8_tcp_ack_rtx(struct ipv8_tcp_sock *isk, u32 ack_seq)
{
	struct sk_buff *rskb, *tmp;

	skb_queue_walk_safe(&isk->rtx_queue, rskb, tmp) {
		if (seq_after(IPV8_RTX_CB(rskb)->end_seq, ack_seq))
			break;
		skb_unlink(rskb, &isk->rtx_queue);
		kfree_skb(rskb);
	}
	isk->rtx_count = 0;
	isk->dup_acks = 0;
	if (skb_queue_empty(&isk->rtx_queue))
		timer_delete(&isk->rtx_timer);
	else
		mod_timer(&isk->rtx_timer,
			  jiffies + msecs_to_jiffies(IPV8_TCP_RTO_MS));
	isk->sk.sk_write_space(&isk->sk);
}

static void ipv8_tcp_ofo_queue(struct ipv8_tcp_sock *isk, struct sk_buff *skb,
			       u32 seq, u32 end_seq, bool fin)
{
	struct sk_buff *pos;

	if (skb_queue_len(&isk->ofo_queue) >= IPV8_TCP_OFO_MAX) {
		kfree_skb(skb);
		return;
	}
	IPV8_RTX_CB(skb)->seq = seq;
	IPV8_RTX_CB(skb)->end_seq = end_seq;
	IPV8_RTX_CB(skb)->fin = fin;

	skb_queue_walk(&isk->ofo_queue, pos) {
		if (IPV8_RTX_CB(pos)->seq == seq) {
			kfree_skb(skb);
			return;
		}
		if (seq_after(IPV8_RTX_CB(pos)->seq, seq)) {
			__skb_queue_before(&isk->ofo_queue, pos, skb);
			return;
		}
	}
	skb_queue_tail(&isk->ofo_queue, skb);
}

static void ipv8_tcp_ofo_drain(struct sock *sk, bool *saw_fin)
{
	struct ipv8_tcp_sock *isk = ipv8_tsk(sk);
	struct sk_buff *oskb;

	while ((oskb = skb_peek(&isk->ofo_queue)) != NULL) {
		u32 oseq = IPV8_RTX_CB(oskb)->seq;
		u32 oend = IPV8_RTX_CB(oskb)->end_seq;
		bool ofin = IPV8_RTX_CB(oskb)->fin;

		if (seq_after(oseq, isk->rcv_nxt))
			break;
		skb_unlink(oskb, &isk->ofo_queue);
		if (!seq_after(oend, isk->rcv_nxt)) {
			kfree_skb(oskb);
			continue;
		}
		if (seq_before(oseq, isk->rcv_nxt))
			skb_pull(oskb, isk->rcv_nxt - oseq);
		isk->rcv_nxt = oend;
		if (ofin) {
			isk->rcv_nxt++;
			*saw_fin = true;
		}
		if (sock_queue_rcv_skb(sk, oskb))
			kfree_skb(oskb);
	}
}

static void ipv8_tcp_handle_listen(struct sock *sk, struct sk_buff *skb,
				   const struct ipv8_shim *shim,
				   const struct iphdr *ip4,
				   const struct tcphdr *th)
{
	struct ipv8_tcp_sock *lsk = ipv8_tsk(sk);
	struct ipv8_tcp_sock *cisk;
	struct sock *csk;

	if (th->rst || th->ack || !th->syn)
		goto drop;

	spin_lock_bh(&ipv8_tcp_lock);
	if (lsk->accept_q_len >= (int)sk->sk_max_ack_backlog) {
		spin_unlock_bh(&ipv8_tcp_lock);
		goto drop;
	}
	spin_unlock_bh(&ipv8_tcp_lock);

	csk = sk_alloc(sock_net(sk), AF_INET8, GFP_ATOMIC,
		       &ipv8_tcp_proto, 1);
	if (!csk)
		goto drop;

	sock_init_data(NULL, csk);
	ipv8_tcp_init_sock(csk);

	cisk = ipv8_tsk(csk);
	cisk->bind_rn = shim->daddr_rn;
	cisk->bind_la = ip4->daddr;
	cisk->bind_port = th->dest;
	cisk->peer_rn = shim->saddr_rn;
	cisk->peer_la = ip4->saddr;
	cisk->peer_port = th->source;
	cisk->connected = true;
	cisk->parent = lsk;

	cisk->rcv_nxt = ntohl(th->seq) + 1;
	cisk->snd_una = get_random_u32();
	cisk->snd_nxt = cisk->snd_una + 1;
	cisk->snd_wnd = ntohs(th->window);
	csk->sk_state = TCP_SYN_RECV;

	spin_lock_bh(&ipv8_tcp_lock);
	list_add_tail(&cisk->node, &ipv8_tcp_list);
	spin_unlock_bh(&ipv8_tcp_lock);

	if (ipv8_tcp_send_seg(csk, TCPHDR_SYN | TCPHDR_ACK,
			      cisk->snd_una, cisk->rcv_nxt, NULL, 0, true)) {
		spin_lock_bh(&ipv8_tcp_lock);
		list_del_init(&cisk->node);
		spin_unlock_bh(&ipv8_tcp_lock);
		ipv8_timer_delete_sync(&cisk->rtx_timer);
		skb_queue_purge(&cisk->rtx_queue);
		sock_put(csk);
		goto drop;
	}

drop:
	kfree_skb(skb);
}

static int ipv8_tcp_do_rcv(struct sock *sk, struct sk_buff *skb)
{
	struct ipv8_tcp_sock *isk = ipv8_tsk(sk);
	const struct ipv8_shim *shim = ipv8_shim_hdr(skb);
	const struct iphdr *ip4 = ipv8_inner_ip4(skb);
	unsigned int hlen = IPV8_SHIM_LEN + ip4->ihl * 4;
	const struct tcphdr *th = (const struct tcphdr *)(skb->data + hlen);
	unsigned int tcp_hlen = th->doff * 4;
	unsigned int data_len = skb->len - hlen - tcp_hlen;
	u32 seq = ntohl(th->seq);
	u32 ack_seq = ntohl(th->ack_seq);

	if (sk->sk_state == TCP_LISTEN) {
		ipv8_tcp_handle_listen(sk, skb, shim, ip4, th);
		return 0;
	}

	if (th->rst) {
		skb_queue_purge(&isk->rtx_queue);
		timer_delete(&isk->rtx_timer);
		sk->sk_err = ECONNRESET;
		sk->sk_state = TCP_CLOSE;
		sk->sk_shutdown = SHUTDOWN_MASK;
		sk->sk_error_report(sk);
		sk->sk_state_change(sk);
		kfree_skb(skb);
		return 0;
	}

	if (sk->sk_state == TCP_SYN_SENT) {
		if (!th->syn || !th->ack || ack_seq != isk->snd_nxt) {
			ipv8_tcp_send_rst(sock_net(sk), shim->daddr_rn,
					  ip4->daddr, th->dest, shim->saddr_rn,
					  ip4->saddr, th->source,
					  th->ack ? ack_seq : 0, 0, false);
			kfree_skb(skb);
			return 0;
		}
		ipv8_tcp_ack_rtx(isk, ack_seq);
		isk->snd_una = ack_seq;
		isk->rcv_nxt = seq + 1;
		isk->snd_wnd = ntohs(th->window);
		sk->sk_state = TCP_ESTABLISHED;
		ipv8_tcp_send_seg(sk, TCPHDR_ACK, isk->snd_nxt, isk->rcv_nxt,
				  NULL, 0, false);
		sk->sk_state_change(sk);
		kfree_skb(skb);
		return 0;
	}

	if (th->ack && !seq_before(ack_seq, isk->snd_una) &&
	    !seq_after(ack_seq, isk->snd_nxt)) {
		u16 new_wnd = ntohs(th->window);

		if (new_wnd != isk->snd_wnd) {
			isk->snd_wnd = new_wnd;
			sk->sk_write_space(sk);
		}
		if (seq_after(ack_seq, isk->snd_una)) {
			isk->snd_una = ack_seq;
			ipv8_tcp_ack_rtx(isk, ack_seq);
			if (sk->sk_state == TCP_SYN_RECV &&
			    isk->snd_una == isk->snd_nxt) {
				struct ipv8_tcp_sock *parent = NULL;

				sk->sk_state = TCP_ESTABLISHED;
				spin_lock_bh(&ipv8_tcp_lock);
				parent = isk->parent;
				if (parent && parent->sk.sk_state == TCP_LISTEN) {
					list_add_tail(&isk->accept_node,
						      &parent->accept_q);
					parent->accept_q_len++;
					sock_hold(&parent->sk);
				} else {
					parent = NULL;
				}
				spin_unlock_bh(&ipv8_tcp_lock);
				if (parent) {
					parent->sk.sk_data_ready(&parent->sk);
					sock_put(&parent->sk);
				}
			} else if (sk->sk_state == TCP_FIN_WAIT1 &&
				   isk->snd_una == isk->snd_nxt) {
				sk->sk_state = TCP_FIN_WAIT2;
			} else if (sk->sk_state == TCP_LAST_ACK &&
				   isk->snd_una == isk->snd_nxt) {
				sk->sk_state = TCP_CLOSE;
				sk->sk_state_change(sk);
			}
		} else if (data_len == 0 && !th->fin && !th->syn &&
			   !skb_queue_empty(&isk->rtx_queue)) {
			/* Fast retransmit on 3 duplicate ACKs. */
			isk->dup_acks++;
			if (isk->dup_acks == 3) {
				struct sk_buff *head = skb_peek(&isk->rtx_queue);
				struct sk_buff *copy = head ?
					skb_copy(head, GFP_ATOMIC) : NULL;
				u8 mode;
				int oif;
				__be32 tun, nh_la;

				if (copy &&
				    !ipv8_tcp_route_out(sock_net(sk),
							isk->peer_rn,
							isk->peer_la,
							&mode, &oif, &tun,
							&nh_la))
					ipv8_sock_xmit_skb(sock_net(sk), copy,
							   isk->peer_rn, mode,
							   oif, tun, nh_la);
				else
					kfree_skb(copy);
			}
		}
	}

	if (data_len > 0) {
		if (seq == isk->rcv_nxt &&
		    !(sk->sk_shutdown & RCV_SHUTDOWN)) {
			bool saw_fin = th->fin;

			skb_pull(skb, hlen + tcp_hlen);
			skb_dst_drop(skb);
			isk->rcv_nxt += data_len;
			if (saw_fin)
				isk->rcv_nxt++;
			if (sock_queue_rcv_skb(sk, skb))
				kfree_skb(skb);
			ipv8_tcp_ofo_drain(sk, &saw_fin);
			if (saw_fin) {
				sk->sk_shutdown |= RCV_SHUTDOWN;
				if (sk->sk_state == TCP_ESTABLISHED)
					sk->sk_state = TCP_CLOSE_WAIT;
				else if (sk->sk_state == TCP_FIN_WAIT1 ||
					 sk->sk_state == TCP_FIN_WAIT2)
					sk->sk_state = TCP_CLOSE;
			}
			ipv8_tcp_send_seg(sk, TCPHDR_ACK, isk->snd_nxt,
					  isk->rcv_nxt, NULL, 0, false);
			if (saw_fin)
				sk->sk_state_change(sk);
			return 0;
		}
		if (seq_after(seq, isk->rcv_nxt) &&
		    !(sk->sk_shutdown & RCV_SHUTDOWN)) {
			skb_pull(skb, hlen + tcp_hlen);
			skb_dst_drop(skb);
			ipv8_tcp_ofo_queue(isk, skb, seq, seq + data_len,
					   th->fin);
			ipv8_tcp_send_seg(sk, TCPHDR_ACK, isk->snd_nxt,
					  isk->rcv_nxt, NULL, 0, false);
			return 0;
		}
		ipv8_tcp_send_seg(sk, TCPHDR_ACK, isk->snd_nxt, isk->rcv_nxt,
				  NULL, 0, false);
		kfree_skb(skb);
		return 0;
	}

	if (th->fin && seq == isk->rcv_nxt) {
		isk->rcv_nxt++;
		sk->sk_shutdown |= RCV_SHUTDOWN;
		if (sk->sk_state == TCP_ESTABLISHED)
			sk->sk_state = TCP_CLOSE_WAIT;
		else if (sk->sk_state == TCP_FIN_WAIT1 ||
			 sk->sk_state == TCP_FIN_WAIT2)
			sk->sk_state = TCP_CLOSE;
		ipv8_tcp_send_seg(sk, TCPHDR_ACK, isk->snd_nxt, isk->rcv_nxt,
				  NULL, 0, false);
		sk->sk_state_change(sk);
		sk->sk_data_ready(sk);
	}

	kfree_skb(skb);
	return 0;
}

static int ipv8_tcp_backlog_rcv(struct sock *sk, struct sk_buff *skb)
{
	return ipv8_tcp_do_rcv(sk, skb);
}

int ipv8_tcp_rcv(struct net *net, struct sk_buff *skb,
		 const struct ipv8_shim *shim, const struct iphdr *ip4,
		 unsigned int hlen)
{
	struct tcphdr *th;
	struct ipv8_tcp_sock *isk;
	struct sock *sk;
	unsigned int tcp_len, tcp_hlen;

	if (!pskb_may_pull(skb, hlen + sizeof(struct tcphdr)))
		return 1;
	shim = ipv8_shim_hdr(skb);
	ip4 = ipv8_inner_ip4(skb);
	th = (struct tcphdr *)(skb->data + hlen);
	tcp_hlen = th->doff * 4;
	tcp_len = skb->len - hlen;
	if (tcp_hlen < sizeof(*th) || tcp_len < tcp_hlen)
		return 1;
	if (!pskb_may_pull(skb, hlen + tcp_hlen))
		return 1;
	shim = ipv8_shim_hdr(skb);
	ip4 = ipv8_inner_ip4(skb);
	th = (struct tcphdr *)(skb->data + hlen);

	if (ipv8_l4_csum(shim->saddr_rn, ip4->saddr, shim->daddr_rn,
			 ip4->daddr, IPPROTO_TCP, tcp_len, skb, hlen))
		return 1;

	spin_lock_bh(&ipv8_tcp_lock);
	isk = ipv8_tcp_lookup_locked(net, shim->saddr_rn, ip4->saddr,
				     th->source, shim->daddr_rn, ip4->daddr,
				     th->dest);
	if (isk && !isk->bind_rn && !isk->bind_la &&
	    !ipv8_sock_addr_local_ok(net, shim->daddr_rn, ip4->daddr))
		isk = NULL;
	sk = isk ? &isk->sk : NULL;
	if (sk)
		sock_hold(sk);
	spin_unlock_bh(&ipv8_tcp_lock);

	if (!sk) {
		bool is_local;

		rcu_read_lock();
		is_local = ipv8_addr_is_local(net, shim->daddr_rn,
					      ip4->daddr, -1);
		rcu_read_unlock();
		if (is_local && !th->rst)
			ipv8_tcp_send_rst(net, shim->daddr_rn, ip4->daddr,
					  th->dest, shim->saddr_rn, ip4->saddr,
					  th->source,
					  th->ack ? ntohl(th->ack_seq) : 0,
					  ntohl(th->seq) +
					  (th->syn ? 1u : 0u) +
					  (tcp_len - tcp_hlen),
					  !th->ack);
		return 1;
	}

	bh_lock_sock(sk);
	if (!sock_owned_by_user(sk)) {
		ipv8_tcp_do_rcv(sk, skb);
	} else if (sk_add_backlog(sk, skb, READ_ONCE(sk->sk_rcvbuf))) {
		kfree_skb(skb);
	}
	bh_unlock_sock(sk);
	sock_put(sk);
	return 0;
}

int ipv8_tcp_init(void)
{
	return proto_register(&ipv8_tcp_proto, 1);
}

void ipv8_tcp_exit(void)
{
	struct ipv8_tcp_sock *isk, *tmp;
	LIST_HEAD(dead);

	spin_lock_bh(&ipv8_tcp_lock);
	list_for_each_entry_safe(isk, tmp, &ipv8_tcp_list, node) {
		list_del_init(&isk->accept_node);
		list_move_tail(&isk->node, &dead);
		isk->parent = NULL;
	}
	spin_unlock_bh(&ipv8_tcp_lock);

	list_for_each_entry_safe(isk, tmp, &dead, node) {
		list_del_init(&isk->node);
		sock_orphan(&isk->sk);
		ipv8_timer_delete_sync(&isk->rtx_timer);
		skb_queue_purge(&isk->rtx_queue);
		skb_queue_purge(&isk->ofo_queue);
		skb_queue_purge(&isk->sk.sk_receive_queue);
		sock_put(&isk->sk);
	}

	proto_unregister(&ipv8_tcp_proto);
}

void ipv8_tcp_pmtu_update(struct net *net, __be32 drn, __be32 dla, __be16 dport,
			  __be32 srn, __be32 sla, __be16 sport, u16 mtu)
{
	struct ipv8_tcp_sock *isk;
	struct sock *sk = NULL;
	u16 new_mss;

	if (mtu < 68)
		mtu = 68;
	new_mss = mtu > 40 ? mtu - 40 : 68;
	if (new_mss > IPV8_TCP_DEF_MSS)
		new_mss = IPV8_TCP_DEF_MSS;

	spin_lock_bh(&ipv8_tcp_lock);
	list_for_each_entry(isk, &ipv8_tcp_list, node) {
		if (sock_net(&isk->sk) == net && isk->connected &&
		    isk->bind_port == sport && isk->peer_port == dport &&
		    isk->peer_rn == drn && isk->peer_la == dla &&
		    (!isk->bind_rn || isk->bind_rn == srn) &&
		    (!isk->bind_la || isk->bind_la == sla)) {
			sk = &isk->sk;
			sock_hold(sk);
			break;
		}
	}
	spin_unlock_bh(&ipv8_tcp_lock);

	if (!sk)
		return;

	bh_lock_sock(sk);
	if (new_mss < ipv8_tsk(sk)->mss)
		ipv8_tsk(sk)->mss = new_mss;
	bh_unlock_sock(sk);
	sock_put(sk);
}
