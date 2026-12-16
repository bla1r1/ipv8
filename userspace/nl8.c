// SPDX-License-Identifier: GPL-2.0
/* Generic Netlink client helpers for IPv8 userspace daemons. */
#include "nl8.h"

#include <errno.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <linux/genetlink.h>
#include <linux/netlink.h>

#define NL8_BUF_SIZE	4096

static struct nlattr *nl8_nla_tail(struct nlmsghdr *n)
{
	return (struct nlattr *)((char *)n + NLMSG_ALIGN(n->nlmsg_len));
}

static void nl8_add_attr(struct nlmsghdr *n, uint16_t type, const void *data,
			 size_t len)
{
	size_t alen = NLA_HDRLEN + len;
	struct nlattr *a = nl8_nla_tail(n);

	a->nla_type = type;
	a->nla_len = (uint16_t)alen;
	memcpy((char *)a + NLA_HDRLEN, data, len);
	n->nlmsg_len = NLMSG_ALIGN(n->nlmsg_len) + NLMSG_ALIGN(alen);
}

static void nl8_add_be32(struct nlmsghdr *n, uint16_t type, uint32_t host)
{
	uint32_t be = ipv8_cpu_to_be32(host);

	nl8_add_attr(n, type, &be, sizeof(be));
}

static void nl8_add_u32(struct nlmsghdr *n, uint16_t type, uint32_t val)
{
	nl8_add_attr(n, type, &val, sizeof(val));
}

static struct nlmsghdr *nl8_msg_init(struct nl8_ctx *ctx, char *buf,
				     uint16_t type, uint8_t cmd,
				     uint8_t version, uint16_t flags)
{
	struct nlmsghdr *n = (struct nlmsghdr *)buf;
	struct genlmsghdr *g;

	memset(buf, 0, NLMSG_HDRLEN + GENL_HDRLEN);
	n->nlmsg_len = NLMSG_LENGTH(GENL_HDRLEN);
	n->nlmsg_type = type;
	n->nlmsg_flags = flags;
	n->nlmsg_seq = ctx->seq++;
	n->nlmsg_pid = 0;
	g = (struct genlmsghdr *)(buf + NLMSG_HDRLEN);
	g->cmd = cmd;
	g->version = version;
	return n;
}

static int nl8_tx_ack(struct nl8_ctx *ctx, struct nlmsghdr *n)
{
	char rx[NL8_BUF_SIZE];
	ssize_t rlen;
	struct nlmsghdr *rh;

	if (send(ctx->fd, n, n->nlmsg_len, 0) < 0)
		return -errno;

	rlen = recv(ctx->fd, rx, sizeof(rx), 0);
	if (rlen < 0)
		return -errno;
	if ((size_t)rlen < NLMSG_HDRLEN)
		return -EPROTO;

	rh = (struct nlmsghdr *)rx;
	if (rh->nlmsg_type == NLMSG_ERROR) {
		struct nlmsgerr *err = (struct nlmsgerr *)NLMSG_DATA(rh);

		return err->error; /* 0 on ACK, negative errno on error */
	}
	return 0;
}

static uint32_t nl8_parse_mcgrp_events(const struct nlattr *mcast_attr)
{
	const char *pos = (const char *)mcast_attr + NLA_HDRLEN;
	int rem = (int)mcast_attr->nla_len - NLA_HDRLEN;

	while (rem >= (int)NLA_HDRLEN) {
		const struct nlattr *grp = (const struct nlattr *)pos;
		const char *gpos;
		int grem;
		uint32_t id = 0;
		bool name_match = false;

		if (grp->nla_len < NLA_HDRLEN || (int)grp->nla_len > rem)
			break;
		gpos = (const char *)grp + NLA_HDRLEN;
		grem = (int)grp->nla_len - NLA_HDRLEN;
		while (grem >= (int)NLA_HDRLEN) {
			const struct nlattr *ga = (const struct nlattr *)gpos;

			if (ga->nla_len < NLA_HDRLEN || (int)ga->nla_len > grem)
				break;
			if (ga->nla_type == CTRL_ATTR_MCAST_GRP_ID &&
			    ga->nla_len >= NLA_HDRLEN + sizeof(uint32_t)) {
				memcpy(&id, (const char *)ga + NLA_HDRLEN,
				       sizeof(id));
			} else if (ga->nla_type == CTRL_ATTR_MCAST_GRP_NAME) {
				const char *nm = (const char *)ga + NLA_HDRLEN;

				if (strcmp(nm, IPV8_MCGRP_EVENTS) == 0)
					name_match = true;
			}
			grem -= NLMSG_ALIGN(ga->nla_len);
			gpos += NLMSG_ALIGN(ga->nla_len);
		}
		if (name_match && id != 0)
			return id;
		rem -= NLMSG_ALIGN(grp->nla_len);
		pos += NLMSG_ALIGN(grp->nla_len);
	}
	return 0;
}

static int nl8_resolve_family(struct nl8_ctx *ctx)
{
	char buf[NL8_BUF_SIZE];
	struct nlmsghdr *n;
	ssize_t rlen;
	struct nlmsghdr *rh;
	const char *pos;
	int rem;

	n = nl8_msg_init(ctx, buf, GENL_ID_CTRL, CTRL_CMD_GETFAMILY, 1,
			 NLM_F_REQUEST);
	nl8_add_attr(n, CTRL_ATTR_FAMILY_NAME, IPV8_GENL_NAME,
		     strlen(IPV8_GENL_NAME) + 1);

	if (send(ctx->fd, n, n->nlmsg_len, 0) < 0)
		return -errno;

	rlen = recv(ctx->fd, buf, sizeof(buf), 0);
	if (rlen < 0)
		return -errno;
	if ((size_t)rlen < NLMSG_HDRLEN + GENL_HDRLEN)
		return -EPROTO;

	rh = (struct nlmsghdr *)buf;
	if (rh->nlmsg_type == NLMSG_ERROR) {
		struct nlmsgerr *err = (struct nlmsgerr *)NLMSG_DATA(rh);

		return err->error ? err->error : -ENOENT;
	}

	pos = buf + NLMSG_HDRLEN + GENL_HDRLEN;
	rem = (int)rh->nlmsg_len - (NLMSG_HDRLEN + GENL_HDRLEN);
	while (rem >= (int)NLA_HDRLEN) {
		const struct nlattr *a = (const struct nlattr *)pos;

		if (a->nla_len < NLA_HDRLEN || (int)a->nla_len > rem)
			break;
		if (a->nla_type == CTRL_ATTR_FAMILY_ID &&
		    a->nla_len >= NLA_HDRLEN + sizeof(uint16_t)) {
			memcpy(&ctx->family_id, (const char *)a + NLA_HDRLEN,
			       sizeof(ctx->family_id));
		} else if (a->nla_type == CTRL_ATTR_MCAST_GROUPS) {
			ctx->events_mcgrp_id = nl8_parse_mcgrp_events(a);
		}
		rem -= NLMSG_ALIGN(a->nla_len);
		pos += NLMSG_ALIGN(a->nla_len);
	}
	return ctx->family_id != 0 ? 0 : -ENOENT;
}

int nl8_open(struct nl8_ctx *ctx)
{
	struct sockaddr_nl sa;
	int rc;

	memset(ctx, 0, sizeof(*ctx));
	ctx->seq = 1;
	ctx->fd = socket(AF_NETLINK, SOCK_RAW, NETLINK_GENERIC);
	if (ctx->fd < 0)
		return -errno;

	memset(&sa, 0, sizeof(sa));
	sa.nl_family = AF_NETLINK;
	if (bind(ctx->fd, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
		rc = -errno;
		close(ctx->fd);
		ctx->fd = -1;
		return rc;
	}

	rc = nl8_resolve_family(ctx);
	if (rc < 0) {
		close(ctx->fd);
		ctx->fd = -1;
		return rc;
	}
	return 0;
}

void nl8_close(struct nl8_ctx *ctx)
{
	if (ctx->fd >= 0) {
		close(ctx->fd);
		ctx->fd = -1;
	}
}

int nl8_subscribe_events(struct nl8_ctx *ctx)
{
	int grp;

	if (ctx->events_mcgrp_id == 0)
		return -ENOENT;
	grp = (int)ctx->events_mcgrp_id;
	if (setsockopt(ctx->fd, SOL_NETLINK, NETLINK_ADD_MEMBERSHIP,
		       &grp, sizeof(grp)) < 0)
		return -errno;
	return 0;
}

int nl8_recv_rn_miss(struct nl8_ctx *ctx, struct nl8_rn_miss_event *ev,
		     int timeout_ms)
{
	char buf[NL8_BUF_SIZE];
	struct pollfd pfd;
	ssize_t rlen;
	struct nlmsghdr *rh;
	struct genlmsghdr *gh;
	const char *pos;
	int rem;

	memset(ev, 0, sizeof(*ev));
	for (;;) {
		if (timeout_ms >= 0) {
			int prc;

			pfd.fd = ctx->fd;
			pfd.events = POLLIN;
			pfd.revents = 0;
			prc = poll(&pfd, 1, timeout_ms);
			if (prc == 0)
				return -ETIMEDOUT;
			if (prc < 0) {
				if (errno == EINTR)
					continue;
				return -errno;
			}
		}

		rlen = recv(ctx->fd, buf, sizeof(buf), 0);
		if (rlen < 0) {
			if (errno == EINTR)
				continue;
			return -errno;
		}
		if ((size_t)rlen < NLMSG_HDRLEN + GENL_HDRLEN)
			continue;
		rh = (struct nlmsghdr *)buf;
		if (rh->nlmsg_type != ctx->family_id)
			continue;
		gh = (struct genlmsghdr *)(buf + NLMSG_HDRLEN);
		if (gh->cmd != IPV8_CMD_RN_MISS)
			continue;

		pos = buf + NLMSG_HDRLEN + GENL_HDRLEN;
		rem = (int)rh->nlmsg_len - (NLMSG_HDRLEN + GENL_HDRLEN);
		while (rem >= (int)NLA_HDRLEN) {
			const struct nlattr *a = (const struct nlattr *)pos;

			if (a->nla_len < NLA_HDRLEN || (int)a->nla_len > rem)
				break;
			if (a->nla_type == IPV8_ATTR_RN &&
			    a->nla_len >= NLA_HDRLEN + sizeof(uint32_t)) {
				uint32_t be;

				memcpy(&be, (const char *)a + NLA_HDRLEN,
				       sizeof(be));
				ev->dst_rn = ipv8_be32_to_cpu(be);
			} else if (a->nla_type == IPV8_ATTR_LA &&
				   a->nla_len >= NLA_HDRLEN + sizeof(uint32_t)) {
				uint32_t be;

				memcpy(&be, (const char *)a + NLA_HDRLEN,
				       sizeof(be));
				ev->dst_la = ipv8_be32_to_cpu(be);
			} else if (a->nla_type == IPV8_ATTR_DST &&
				   a->nla_len >= NLA_HDRLEN + sizeof(struct ipv8_addr)) {
				const struct ipv8_addr *addr =
					(const struct ipv8_addr *)((const char *)a + NLA_HDRLEN);
				ev->dst_rn = ipv8_be32_to_cpu(addr->rn);
				ev->dst_la = ipv8_be32_to_cpu(addr->la);
			} else if (a->nla_type == IPV8_ATTR_SRC &&
				   a->nla_len >= NLA_HDRLEN + sizeof(struct ipv8_addr)) {
				const struct ipv8_addr *addr =
					(const struct ipv8_addr *)((const char *)a + NLA_HDRLEN);
				ev->src_rn = ipv8_be32_to_cpu(addr->rn);
				ev->src_la = ipv8_be32_to_cpu(addr->la);
			} else if (a->nla_type == IPV8_ATTR_IFINDEX &&
				   a->nla_len >= NLA_HDRLEN + sizeof(uint32_t)) {
				memcpy(&ev->ifindex,
				       (const char *)a + NLA_HDRLEN,
				       sizeof(ev->ifindex));
			}
			rem -= NLMSG_ALIGN(a->nla_len);
			pos += NLMSG_ALIGN(a->nla_len);
		}
		return 0;
	}
}

int nl8_route_add(struct nl8_ctx *ctx, uint32_t rn, uint32_t rn_mask,
		  uint32_t la, uint32_t prefix_len, uint32_t ifindex,
		  uint32_t fwd_mode, uint32_t gw_la, uint32_t tunnel_v4,
		  uint32_t flags)
{
	char buf[NL8_BUF_SIZE];
	struct nlmsghdr *n;

	n = nl8_msg_init(ctx, buf, ctx->family_id, IPV8_CMD_ROUTE_ADD,
			 IPV8_GENL_VERSION, NLM_F_REQUEST | NLM_F_ACK);
	nl8_add_be32(n, IPV8_ATTR_RN, rn);
	if (rn_mask != 0xFFFFFFFFu)
		nl8_add_be32(n, IPV8_ATTR_RN_MASK, rn_mask);
	nl8_add_be32(n, IPV8_ATTR_LA, la);
	nl8_add_u32(n, IPV8_ATTR_PREFIX, prefix_len);
	nl8_add_u32(n, IPV8_ATTR_FWD_MODE, fwd_mode);
	if (flags != 0)
		nl8_add_u32(n, IPV8_ATTR_FLAGS, flags);
	nl8_add_u32(n, IPV8_ATTR_IFINDEX, ifindex);
	if (gw_la != 0)
		nl8_add_be32(n, IPV8_ATTR_GW_LA, gw_la);
	if (tunnel_v4 != 0)
		nl8_add_be32(n, IPV8_ATTR_TUNNEL_V4, tunnel_v4);

	return nl8_tx_ack(ctx, n);
}

int nl8_route_del(struct nl8_ctx *ctx, uint32_t rn, uint32_t rn_mask,
		  uint32_t la, uint32_t prefix_len)
{
	char buf[NL8_BUF_SIZE];
	struct nlmsghdr *n;

	n = nl8_msg_init(ctx, buf, ctx->family_id, IPV8_CMD_ROUTE_DEL,
			 IPV8_GENL_VERSION, NLM_F_REQUEST | NLM_F_ACK);
	nl8_add_be32(n, IPV8_ATTR_RN, rn);
	if (rn_mask != 0xFFFFFFFFu)
		nl8_add_be32(n, IPV8_ATTR_RN_MASK, rn_mask);
	nl8_add_be32(n, IPV8_ATTR_LA, la);
	nl8_add_u32(n, IPV8_ATTR_PREFIX, prefix_len);

	return nl8_tx_ack(ctx, n);
}

int nl8_dev_set_outside(struct nl8_ctx *ctx, uint32_t ifindex, bool outside)
{
	char buf[NL8_BUF_SIZE];
	struct nlmsghdr *n;
	uint32_t flags = outside ? IPV8_IF_F_OUTSIDE : 0u;

	n = nl8_msg_init(ctx, buf, ctx->family_id, IPV8_CMD_DEV_SET,
			 IPV8_GENL_VERSION, NLM_F_REQUEST | NLM_F_ACK);
	nl8_add_u32(n, IPV8_ATTR_IFINDEX, ifindex);
	nl8_add_u32(n, IPV8_ATTR_FLAGS, flags);
	return nl8_tx_ack(ctx, n);
}
