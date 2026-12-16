// SPDX-License-Identifier: GPL-2.0
/* ipv8ctl - userspace control tool for the IPv8 kernel module. */
#include "ipv8_core.h"

#include <arpa/inet.h>
#include <errno.h>
#include <net/if.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <linux/genetlink.h>
#include <linux/netlink.h>

#define NL_BUF		4096

static uint32_t nl_seq = 1;

static void usage(void)
{
	fprintf(stderr,
		"usage:\n"
		"  ipv8ctl addr parse <RN-LA[/len]>\n"
		"  ipv8ctl addr add <RN-LA[/len]> [dev <ifname>]\n"
		"  ipv8ctl addr del <RN-LA[/len]> [dev <ifname>]\n"
		"  ipv8ctl addr list\n"
		"  ipv8ctl route add <RN-LA[/len]> [dev <ifname>] [mode native|vrf]\n"
		"                  [gw <ipv4>] [via4 <ipv4>]\n"
		"  ipv8ctl route del <RN-LA[/len]>\n"
		"  ipv8ctl route get <RN-LA>\n"
		"  ipv8ctl route list\n"
		"  ipv8ctl neigh add <RN-LA> lladdr <aa:bb:cc:dd:ee:ff> [dev <ifname>]\n"
		"  ipv8ctl neigh del <RN-LA> [dev <ifname>]\n"
		"  ipv8ctl neigh get <RN-LA> [dev <ifname>]\n"
		"  ipv8ctl neigh list\n"
		"  ipv8ctl dev set <ifname> outside on|off\n"
		"  ipv8ctl monitor [count]\n"
		"  ipv8ctl stats\n");
}

static struct nlattr *nla_tail(struct nlmsghdr *n)
{
	return (struct nlattr *)((char *)n + NLMSG_ALIGN(n->nlmsg_len));
}

static void add_attr(struct nlmsghdr *n, uint16_t type, const void *data,
		     size_t len)
{
	size_t alen = NLA_HDRLEN + len;
	struct nlattr *a = nla_tail(n);

	a->nla_type = type;
	a->nla_len = (uint16_t)alen;
	memcpy((char *)a + NLA_HDRLEN, data, len);
	n->nlmsg_len = NLMSG_ALIGN(n->nlmsg_len) + NLMSG_ALIGN(alen);
}

static void add_be32(struct nlmsghdr *n, uint16_t type, uint32_t host)
{
	uint32_t be = ipv8_cpu_to_be32(host);

	add_attr(n, type, &be, sizeof(be));
}

static void add_u32(struct nlmsghdr *n, uint16_t type, uint32_t val)
{
	add_attr(n, type, &val, sizeof(val));
}

/* Parse "aa:bb:cc:dd:ee:ff" into a 6-byte link-layer address. */
static bool lladdr_parse(const char *str, uint8_t out[6])
{
	unsigned int bytes[6];
	int i;

	if (sscanf(str, "%x:%x:%x:%x:%x:%x",
		   &bytes[0], &bytes[1], &bytes[2],
		   &bytes[3], &bytes[4], &bytes[5]) != 6)
		return false;
	for (i = 0; i < 6; i++) {
		if (bytes[i] > 0xFFu)
			return false;
		out[i] = (uint8_t)bytes[i];
	}
	return true;
}

static void lladdr_format(const uint8_t ll[6], char *buf, size_t buflen)
{
	snprintf(buf, buflen, "%02x:%02x:%02x:%02x:%02x:%02x",
		 ll[0], ll[1], ll[2], ll[3], ll[4], ll[5]);
}

static struct nlmsghdr *msg_init(char *buf, uint16_t family, uint8_t cmd)
{
	struct nlmsghdr *n = (struct nlmsghdr *)buf;
	struct genlmsghdr *g;

	memset(buf, 0, NLMSG_HDRLEN + GENL_HDRLEN);
	n->nlmsg_len = NLMSG_LENGTH(GENL_HDRLEN);
	n->nlmsg_type = family;
	n->nlmsg_flags = NLM_F_REQUEST;
	n->nlmsg_seq = nl_seq++;
	n->nlmsg_pid = 0;
	g = (struct genlmsghdr *)(buf + NLMSG_HDRLEN);
	g->cmd = cmd;
	g->version = IPV8_GENL_VERSION;
	return n;
}

static int nl_open(void)
{
	struct sockaddr_nl sa;
	int fd;

	fd = socket(AF_NETLINK, SOCK_RAW, NETLINK_GENERIC);
	if (fd < 0) {
		fprintf(stderr, "ipv8ctl: netlink socket: %s\n",
			strerror(errno));
		return -1;
	}
	memset(&sa, 0, sizeof(sa));
	sa.nl_family = AF_NETLINK;
	if (bind(fd, (struct sockaddr *)&sa, sizeof(sa)) < 0) {
		fprintf(stderr, "ipv8ctl: bind: %s\n", strerror(errno));
		close(fd);
		return -1;
	}
	return fd;
}

static int nl_send(int fd, struct nlmsghdr *n)
{
	struct sockaddr_nl sa;

	memset(&sa, 0, sizeof(sa));
	sa.nl_family = AF_NETLINK;
	if (sendto(fd, n, n->nlmsg_len, 0, (struct sockaddr *)&sa,
		   sizeof(sa)) < 0) {
		fprintf(stderr, "ipv8ctl: send: %s\n", strerror(errno));
		return -1;
	}
	return 0;
}

/*
 * Receive the reply to @seq. Returns the payload length on success, -1 on a
 * netlink error message or socket failure.
 */
static ssize_t nl_recv(int fd, uint32_t seq, char *buf, size_t buflen)
{
	struct nlmsghdr *n = (struct nlmsghdr *)buf;
	ssize_t len;

	for (;;) {
		len = recv(fd, buf, buflen, 0);
		if (len < 0) {
			fprintf(stderr, "ipv8ctl: recv: %s\n", strerror(errno));
			return -1;
		}
		if ((size_t)len < NLMSG_HDRLEN)
			continue;
		if (n->nlmsg_seq != seq)
			continue;
		if (n->nlmsg_type == NLMSG_DONE)
			return 0;
		if (n->nlmsg_type == NLMSG_ERROR) {
			int err = *(int *)NLMSG_DATA(n);

			if (err) {
				fprintf(stderr, "ipv8ctl: netlink error: %s\n",
					err < 0 ? strerror(-err) : "unknown");
				return -1;
			}
			return 0;
		}
		return len;
	}
}

/* Walk the attributes of a generic netlink reply. */
static void nl_for_each_attr(const char *buf, size_t len,
			     void (*cb)(uint16_t type, const void *data,
					size_t len, void *ctx),
			     void *ctx)
{
	size_t off = NLMSG_HDRLEN + GENL_HDRLEN;

	if (len < off)
		return;
	off = NLMSG_ALIGN(off);
	while (off + NLA_HDRLEN <= len) {
		const struct nlattr *a = (const struct nlattr *)(buf + off);

		if (a->nla_len < NLA_HDRLEN || off + a->nla_len > len)
			break;
		if (a->nla_type != 0)
			cb(a->nla_type, buf + off + NLA_HDRLEN,
			   a->nla_len - NLA_HDRLEN, ctx);
		off += NLA_ALIGN(a->nla_len);
	}
}
/* --- Generic Netlink family resolution --------------------------------- */

struct fam_ctx {
	uint16_t id;
	bool found;
	uint32_t mcast_id;
	bool has_mcast;
};

static void mcast_grp_cb(const char *data, size_t len, struct fam_ctx *f)
{
	size_t off = 0;
	const char *name = NULL;
	uint32_t id = 0;
	bool got_id = false;

	while (off + NLA_HDRLEN <= len) {
		const struct nlattr *a = (const struct nlattr *)(data + off);
		const char *val = data + off + NLA_HDRLEN;
		size_t vlen;

		if (a->nla_len < NLA_HDRLEN || off + a->nla_len > len)
			break;
		vlen = a->nla_len - NLA_HDRLEN;
		if (a->nla_type == CTRL_ATTR_MCAST_GRP_NAME && vlen > 0)
			name = val;
		else if (a->nla_type == CTRL_ATTR_MCAST_GRP_ID &&
			 vlen >= sizeof(uint32_t)) {
			memcpy(&id, val, sizeof(id));
			got_id = true;
		}
		off += NLA_ALIGN(a->nla_len);
	}
	if (name && got_id && !strcmp(name, IPV8_MCGRP_EVENTS)) {
		f->mcast_id = id;
		f->has_mcast = true;
	}
}

static void fam_cb(uint16_t type, const void *data, size_t len, void *ctx)
{
	struct fam_ctx *f = ctx;

	if (type == CTRL_ATTR_FAMILY_ID && len >= sizeof(uint16_t)) {
		f->id = *(const uint16_t *)data;
		f->found = true;
	} else if (type == CTRL_ATTR_MCAST_GROUPS) {
		size_t off = 0;
		const char *p = data;

		while (off + NLA_HDRLEN <= len) {
			const struct nlattr *a = (const struct nlattr *)(p + off);

			if (a->nla_len < NLA_HDRLEN || off + a->nla_len > len)
				break;
			mcast_grp_cb(p + off + NLA_HDRLEN,
				     a->nla_len - NLA_HDRLEN, f);
			off += NLA_ALIGN(a->nla_len);
		}
	}
}

static int genl_family_info(int fd, uint32_t *mcast_id)
{
	char buf[NL_BUF];
	struct nlmsghdr *n = msg_init(buf, GENL_ID_CTRL, CTRL_CMD_GETFAMILY);
	struct fam_ctx f = {0};
	ssize_t len;

	add_attr(n, CTRL_ATTR_FAMILY_NAME, IPV8_GENL_NAME,
		 strlen(IPV8_GENL_NAME) + 1);
	if (nl_send(fd, n))
		return -1;
	len = nl_recv(fd, n->nlmsg_seq, buf, sizeof(buf));
	if (len < 0)
		return -1;
	nl_for_each_attr(buf, (size_t)len, fam_cb, &f);
	if (!f.found) {
		fprintf(stderr, "ipv8ctl: family '%s' not found\n", IPV8_GENL_NAME);
		return -1;
	}
	if (mcast_id)
		*mcast_id = f.has_mcast ? f.mcast_id : 0;
	return f.id;
}

static int genl_family_id(int fd)
{
	return genl_family_info(fd, NULL);
}

/* --- Subcommands -------------------------------------------------------- */

static int cmd_addr_parse(int argc, char **argv)
{
	struct ipv8_parsed p;
	char canon[IPV8_ADDR_STR_MAX];
	const char *res;

	if (argc != 1 || !ipv8_prefix_parse(argv[0], &p)) {
		fprintf(stderr, "ipv8ctl: invalid locator '%s'\n",
			argc > 0 ? argv[0] : "");
		return -1;
	}
	if (p.has_prefix) {
		if (!ipv8_prefix_format(canon, sizeof(canon), p.rn, p.la, p.prefix_len))
			return -1;
	} else {
		if (!ipv8_addr_format(canon, sizeof(canon), p.rn, p.la))
			return -1;
	}
	printf("locator:   %s\n", canon);
	printf("rn:        0x%08x\n", p.rn);
	printf("la:        0x%08x\n", p.la);
	printf("prefix:    %u\n", p.prefix_len);
	res = ipv8_rn_reserved_name(p.rn);
	printf("rn_class:  %s\n", res ? res : "none");
	return 0;
}

static int cmd_route_add(int fd, uint16_t fam, int argc, char **argv)
{
	char buf[NL_BUF];
	struct nlmsghdr *n;
	struct ipv8_parsed p;
	uint32_t ifindex = 0, mode = IPV8_FWD_NATIVE, flags = 0;
	uint32_t gw_la = 0, via4 = 0;
	bool has_gw = false, has_via4 = false;
	int i;

	if (argc < 1 || !ipv8_route_prefix_parse(argv[0], &p)) {
		fprintf(stderr, "ipv8ctl: invalid locator '%s'\n",
			argc > 0 ? argv[0] : "");
		return -1;
	}
	for (i = 1; i < argc; i++) {
		if (!strcmp(argv[i], "dev") && i + 1 < argc) {
			ifindex = if_nametoindex(argv[++i]);
			if (!ifindex) {
				fprintf(stderr, "ipv8ctl: unknown device '%s'\n",
					argv[i]);
				return -1;
			}
		} else if (!strcmp(argv[i], "mode") && i + 1 < argc) {
			i++;
			if (!strcmp(argv[i], "native"))
				mode = IPV8_FWD_NATIVE;
			else if (!strcmp(argv[i], "vrf"))
				mode = IPV8_FWD_VRF;
			else {
				fprintf(stderr, "ipv8ctl: bad mode '%s'\n", argv[i]);
				return -1;
			}
		} else if (!strcmp(argv[i], "gw") && i + 1 < argc) {
			if (!ipv8_la_parse(argv[++i], &gw_la)) {
				fprintf(stderr, "ipv8ctl: bad gw ipv4 address '%s'\n",
					argv[i]);
				return -1;
			}
			has_gw = true;
		} else if (!strcmp(argv[i], "via4") && i + 1 < argc) {
			if (!ipv8_la_parse(argv[++i], &via4)) {
				fprintf(stderr, "ipv8ctl: bad ipv4 address '%s'\n",
					argv[i]);
				return -1;
			}
			has_via4 = true;
		} else if (!strcmp(argv[i], "isolated")) {
			flags |= IPV8_ROUTE_F_ISOLATED;
		} else {
			fprintf(stderr, "ipv8ctl: unexpected argument '%s'\n",
				argv[i]);
			return -1;
		}
	}

	n = msg_init(buf, fam, IPV8_CMD_ROUTE_ADD);
	n->nlmsg_flags |= NLM_F_ACK;
	add_be32(n, IPV8_ATTR_RN, p.rn);
	if (p.rn_mask != 0xffffffffu)
		add_be32(n, IPV8_ATTR_RN_MASK, p.rn_mask);
	add_be32(n, IPV8_ATTR_LA, p.la);
	add_u32(n, IPV8_ATTR_PREFIX, p.has_prefix ? p.prefix_len : 32u);
	add_u32(n, IPV8_ATTR_FWD_MODE, mode);
	if (flags)
		add_u32(n, IPV8_ATTR_FLAGS, flags);
	add_u32(n, IPV8_ATTR_IFINDEX, ifindex);
	if (has_gw)
		add_be32(n, IPV8_ATTR_GW_LA, gw_la);
	if (has_via4)
		add_be32(n, IPV8_ATTR_TUNNEL_V4, via4);
	if (nl_send(fd, n))
		return -1;
	if (nl_recv(fd, n->nlmsg_seq, buf, sizeof(buf)) < 0)
		return -1;
	printf("route add %s: ok\n", argv[0]);
	return 0;
}

static int cmd_route_del(int fd, uint16_t fam, int argc, char **argv)
{
	char buf[NL_BUF];
	struct nlmsghdr *n;
	struct ipv8_parsed p;

	if (argc != 1 || !ipv8_route_prefix_parse(argv[0], &p)) {
		fprintf(stderr, "ipv8ctl: invalid locator '%s'\n",
			argc > 0 ? argv[0] : "");
		return -1;
	}
	n = msg_init(buf, fam, IPV8_CMD_ROUTE_DEL);
	n->nlmsg_flags |= NLM_F_ACK;
	add_be32(n, IPV8_ATTR_RN, p.rn);
	if (p.rn_mask != 0xffffffffu)
		add_be32(n, IPV8_ATTR_RN_MASK, p.rn_mask);
	add_be32(n, IPV8_ATTR_LA, p.la);
	add_u32(n, IPV8_ATTR_PREFIX, p.has_prefix ? p.prefix_len : 32u);
	if (nl_send(fd, n))
		return -1;
	if (nl_recv(fd, n->nlmsg_seq, buf, sizeof(buf)) < 0)
		return -1;
	printf("route del %s: ok\n", argv[0]);
	return 0;
}
enum {
	IPV8_STAT_RX_PKTS = 32,
	IPV8_STAT_RX_BYTES,
	IPV8_STAT_RX_DROPPED,
	IPV8_STAT_RX_V4_COMPAT,
	IPV8_STAT_TX_PKTS,
	IPV8_STAT_TX_BYTES,
	IPV8_STAT_FWD_PKTS,
	IPV8_STAT_RX_TUN_PKTS,
	IPV8_STAT_TX_TUN_PKTS,
};

static void stat_cb(uint16_t type, const void *data, size_t len, void *ctx)
{
	uint64_t val = 0;

	(void)ctx;
	if (len < sizeof(val))
		return;
	memcpy(&val, data, sizeof(val));
	switch (type) {
	case IPV8_STAT_RX_PKTS:
		printf("rx_packets:    %llu\n", (unsigned long long)val);
		break;
	case IPV8_STAT_RX_BYTES:
		printf("rx_bytes:      %llu\n", (unsigned long long)val);
		break;
	case IPV8_STAT_RX_DROPPED:
		printf("rx_dropped:    %llu\n", (unsigned long long)val);
		break;
	case IPV8_STAT_RX_V4_COMPAT:
		printf("rx_v4_compat:  %llu\n", (unsigned long long)val);
		break;
	case IPV8_STAT_TX_PKTS:
		printf("tx_packets:    %llu\n", (unsigned long long)val);
		break;
	case IPV8_STAT_TX_BYTES:
		printf("tx_bytes:      %llu\n", (unsigned long long)val);
		break;
	case IPV8_STAT_FWD_PKTS:
		printf("fwd_packets:   %llu\n", (unsigned long long)val);
		break;
	case IPV8_STAT_RX_TUN_PKTS:
		printf("rx_tun_pkts:   %llu\n", (unsigned long long)val);
		break;
	case IPV8_STAT_TX_TUN_PKTS:
		printf("tx_tun_pkts:   %llu\n", (unsigned long long)val);
		break;
	default:
		break;
	}
}

static int cmd_stats(int fd, uint16_t fam)
{
	char buf[NL_BUF];
	struct nlmsghdr *n = msg_init(buf, fam, IPV8_CMD_STAT_GET);
	ssize_t len;

	if (nl_send(fd, n))
		return -1;
	len = nl_recv(fd, n->nlmsg_seq, buf, sizeof(buf));
	if (len < 0)
		return -1;
	nl_for_each_attr(buf, (size_t)len, stat_cb, NULL);
	return 0;
}

struct route_row {
	uint32_t rn;
	uint32_t rn_mask;
	uint32_t la;
	uint32_t prefix_len;
	uint32_t fwd_mode;
	uint32_t flags;
	uint32_t ifindex;
	uint32_t tunnel_v4;
	uint32_t gw_la;
	bool seen;
};

static void route_attr_cb(uint16_t type, const void *data, size_t len, void *ctx)
{
	struct route_row *r = ctx;
	uint32_t v;

	if (len < sizeof(v))
		return;
	memcpy(&v, data, sizeof(v));
	switch (type) {
	case IPV8_ATTR_RN:
		r->rn = ntohl(v);
		r->seen = true;
		break;
	case IPV8_ATTR_RN_MASK:
		r->rn_mask = ntohl(v);
		break;
	case IPV8_ATTR_LA:
		r->la = ntohl(v);
		break;
	case IPV8_ATTR_PREFIX:
		r->prefix_len = v;
		break;
	case IPV8_ATTR_FWD_MODE:
		r->fwd_mode = v;
		break;
	case IPV8_ATTR_FLAGS:
		r->flags = v;
		break;
	case IPV8_ATTR_IFINDEX:
		r->ifindex = v;
		break;
	case IPV8_ATTR_TUNNEL_V4:
		r->tunnel_v4 = v;
		break;
	case IPV8_ATTR_GW_LA:
		r->gw_la = v;
		break;
	default:
		break;
	}
}

/* Resolve the FIB entry matching <RN-LA> and print it. */
static int cmd_route_get(int fd, uint16_t fam, int argc, char **argv)
{
	char buf[NL_BUF];
	struct nlmsghdr *n;
	struct ipv8_parsed p;
	struct route_row row;
	char loc_str[64], v4buf[INET_ADDRSTRLEN];
	ssize_t len;

	if (argc != 1 || !ipv8_prefix_parse(argv[0], &p)) {
		fprintf(stderr, "ipv8ctl: invalid locator '%s'\n",
			argc > 0 ? argv[0] : "");
		return -1;
	}

	n = msg_init(buf, fam, IPV8_CMD_ROUTE_GET);
	add_be32(n, IPV8_ATTR_RN, p.rn);
	add_be32(n, IPV8_ATTR_LA, p.la);
	if (nl_send(fd, n))
		return -1;
	len = nl_recv(fd, n->nlmsg_seq, buf, sizeof(buf));
	if (len < 0)
		return -1;

	memset(&row, 0, sizeof(row));
	row.rn_mask = 0xffffffffu;
	nl_for_each_attr(buf, (size_t)len, route_attr_cb, &row);
	if (!row.seen) {
		fprintf(stderr, "ipv8ctl: no route for %s\n", argv[0]);
		return -1;
	}

	ipv8_route_prefix_format(loc_str, sizeof(loc_str), row.rn, row.rn_mask,
				 row.la, (uint8_t)row.prefix_len);
	printf("route:     %s\n", loc_str);
	printf("rn:        0x%08x\n", row.rn);
	if (row.rn_mask != 0xffffffffu)
		printf("rn_mask:   0x%08x\n", row.rn_mask);
	printf("la:        0x%08x\n", row.la);
	printf("prefix:    %u\n", row.prefix_len);
	printf("mode:      %s\n",
	       row.fwd_mode == IPV8_FWD_VRF ? "vrf" : "native");
	if (row.flags & IPV8_ROUTE_F_ISOLATED)
		printf("isolated:  yes\n");
	printf("ifindex:   %u\n", row.ifindex);
	if (row.gw_la != 0) {
		inet_ntop(AF_INET, &row.gw_la, v4buf, sizeof(v4buf));
		printf("gw:        %s\n", v4buf);
	}
	if (row.tunnel_v4 != 0) {
		inet_ntop(AF_INET, &row.tunnel_v4, v4buf, sizeof(v4buf));
		printf("via4:      %s\n", v4buf);
	}
	return 0;
}

static int cmd_route_list(int fd, uint16_t fam)
{
	char buf[NL_BUF];
	struct nlmsghdr *n = msg_init(buf, fam, IPV8_CMD_ROUTE_LIST);
	struct nlmsghdr *h;
	unsigned int rlen;
	ssize_t r;

	n->nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
	if (nl_send(fd, n))
		return -1;

	for (;;) {
		r = recv(fd, buf, sizeof(buf), 0);
		if (r < 0) {
			fprintf(stderr, "ipv8ctl: recv: %s\n", strerror(errno));
			return -1;
		}
		rlen = (unsigned int)r;
		for (h = (struct nlmsghdr *)buf; NLMSG_OK(h, rlen);
		     h = NLMSG_NEXT(h, rlen)) {
			struct route_row row;
			char loc_str[64], v4buf[INET_ADDRSTRLEN];

			if (h->nlmsg_type == NLMSG_DONE)
				return 0;
			if (h->nlmsg_type == NLMSG_ERROR) {
				fprintf(stderr, "ipv8ctl: route list failed\n");
				return -1;
			}
			memset(&row, 0, sizeof(row));
			row.rn_mask = 0xffffffffu;
			nl_for_each_attr((const char *)h, h->nlmsg_len,
					 route_attr_cb, &row);
			ipv8_route_prefix_format(loc_str, sizeof(loc_str),
						 row.rn, row.rn_mask, row.la,
						 (uint8_t)row.prefix_len);
			printf("%s mode %s", loc_str,
			       row.fwd_mode == IPV8_FWD_VRF ? "vrf" : "native");
			if (row.flags & IPV8_ROUTE_F_ISOLATED)
				printf(" isolated");
			if (row.gw_la != 0) {
				inet_ntop(AF_INET, &row.gw_la, v4buf,
					  sizeof(v4buf));
				printf(" gw %s", v4buf);
			}
			if (row.tunnel_v4 != 0) {
				inet_ntop(AF_INET, &row.tunnel_v4, v4buf,
					  sizeof(v4buf));
				printf(" via4 %s", v4buf);
			}
			if (row.ifindex != 0)
				printf(" oif %u", row.ifindex);
			printf("\n");
		}
	}
}

/* --- Neighbor cache subcommands ---------------------------------------- */

struct neigh_row {
	uint32_t rn;
	uint32_t la;
	uint32_t ifindex;
	uint32_t flags;
	uint8_t lladdr[6];
	bool has_lladdr;
};

/* Parse "<RN-LA> [dev <ifname>]" into rn/la/ifindex. Returns 0 on success. */
static int neigh_parse_args(int argc, char **argv, struct ipv8_parsed *p,
			    uint32_t *ifindex)
{
	int i;

	if (argc < 1 || !ipv8_prefix_parse(argv[0], p)) {
		fprintf(stderr, "ipv8ctl: invalid locator '%s'\n",
			argc > 0 ? argv[0] : "");
		return -1;
	}
	*ifindex = 0;
	for (i = 1; i < argc; i++) {
		if (strcmp(argv[i], "dev") || i + 1 >= argc) {
			fprintf(stderr, "ipv8ctl: unexpected argument '%s'\n",
				argv[i]);
			return -1;
		}
		*ifindex = if_nametoindex(argv[++i]);
		if (!*ifindex) {
			fprintf(stderr, "ipv8ctl: unknown device '%s'\n",
				argv[i]);
			return -1;
		}
	}
	return 0;
}

static int cmd_neigh_add(int fd, uint16_t fam, int argc, char **argv)
{
	char buf[NL_BUF];
	char ll[18];
	struct nlmsghdr *n;
	struct ipv8_parsed p;
	uint8_t lladdr[6];
	uint32_t ifindex = 0;
	bool have_ll = false;
	int i;

	if (argc < 1 || !ipv8_prefix_parse(argv[0], &p)) {
		fprintf(stderr, "ipv8ctl: invalid locator '%s'\n",
			argc > 0 ? argv[0] : "");
		return -1;
	}
	for (i = 1; i < argc; i++) {
		if (!strcmp(argv[i], "lladdr") && i + 1 < argc) {
			if (!lladdr_parse(argv[++i], lladdr)) {
				fprintf(stderr, "ipv8ctl: bad lladdr '%s'\n",
					argv[i]);
				return -1;
			}
			have_ll = true;
		} else if (!strcmp(argv[i], "dev") && i + 1 < argc) {
			ifindex = if_nametoindex(argv[++i]);
			if (!ifindex) {
				fprintf(stderr, "ipv8ctl: unknown device '%s'\n",
					argv[i]);
				return -1;
			}
		} else {
			fprintf(stderr, "ipv8ctl: unexpected argument '%s'\n",
				argv[i]);
			return -1;
		}
	}
	if (!have_ll) {
		fprintf(stderr, "ipv8ctl: neigh add requires lladdr\n");
		return -1;
	}

	n = msg_init(buf, fam, IPV8_CMD_NEIGH_ADD);
	n->nlmsg_flags |= NLM_F_ACK;
	add_be32(n, IPV8_ATTR_RN, p.rn);
	add_be32(n, IPV8_ATTR_LA, p.la);
	add_u32(n, IPV8_ATTR_IFINDEX, ifindex);
	add_attr(n, IPV8_ATTR_LLADDR, lladdr, sizeof(lladdr));
	if (nl_send(fd, n))
		return -1;
	if (nl_recv(fd, n->nlmsg_seq, buf, sizeof(buf)) < 0)
		return -1;
	printf("neigh add %s lladdr ", argv[0]);
	lladdr_format(lladdr, ll, sizeof(ll));
	printf("%s", ll);
	if (ifindex)
		printf(" dev %u", ifindex);
	printf(": ok\n");
	return 0;
}

static int cmd_neigh_del(int fd, uint16_t fam, int argc, char **argv)
{
	char buf[NL_BUF];
	struct nlmsghdr *n;
	struct ipv8_parsed p;
	uint32_t ifindex;

	if (neigh_parse_args(argc, argv, &p, &ifindex))
		return -1;

	n = msg_init(buf, fam, IPV8_CMD_NEIGH_DEL);
	n->nlmsg_flags |= NLM_F_ACK;
	add_be32(n, IPV8_ATTR_RN, p.rn);
	add_be32(n, IPV8_ATTR_LA, p.la);
	add_u32(n, IPV8_ATTR_IFINDEX, ifindex);
	if (nl_send(fd, n))
		return -1;
	if (nl_recv(fd, n->nlmsg_seq, buf, sizeof(buf)) < 0)
		return -1;
	printf("neigh del %s: ok\n", argv[0]);
	return 0;
}

static void neigh_attr_cb(uint16_t type, const void *data, size_t len,
			  void *ctx)
{
	struct neigh_row *r = ctx;
	uint32_t v;

	switch (type) {
	case IPV8_ATTR_RN:
		if (len >= sizeof(v)) {
			memcpy(&v, data, sizeof(v));
			r->rn = ntohl(v);
		}
		break;
	case IPV8_ATTR_LA:
		if (len >= sizeof(v)) {
			memcpy(&v, data, sizeof(v));
			r->la = ntohl(v);
		}
		break;
	case IPV8_ATTR_IFINDEX:
		if (len >= sizeof(v))
			memcpy(&r->ifindex, data, sizeof(v));
		break;
	case IPV8_ATTR_FLAGS:
		if (len >= sizeof(v))
			memcpy(&r->flags, data, sizeof(v));
		break;
	case IPV8_ATTR_LLADDR:
		if (len == sizeof(r->lladdr)) {
			memcpy(r->lladdr, data, sizeof(r->lladdr));
			r->has_lladdr = true;
		}
		break;
	default:
		break;
	}
}

static int cmd_neigh_get(int fd, uint16_t fam, int argc, char **argv)
{
	char buf[NL_BUF];
	struct nlmsghdr *n;
	struct ipv8_parsed p;
	struct neigh_row row;
	char ll[18];
	uint32_t ifindex;
	ssize_t len;

	if (neigh_parse_args(argc, argv, &p, &ifindex))
		return -1;

	n = msg_init(buf, fam, IPV8_CMD_NEIGH_GET);
	add_be32(n, IPV8_ATTR_RN, p.rn);
	add_be32(n, IPV8_ATTR_LA, p.la);
	add_u32(n, IPV8_ATTR_IFINDEX, ifindex);
	if (nl_send(fd, n))
		return -1;
	len = nl_recv(fd, n->nlmsg_seq, buf, sizeof(buf));
	if (len < 0)
		return -1;

	memset(&row, 0, sizeof(row));
	nl_for_each_attr(buf, (size_t)len, neigh_attr_cb, &row);
	if (!row.has_lladdr) {
		fprintf(stderr, "ipv8ctl: no neighbor for %s\n", argv[0]);
		return -1;
	}
	lladdr_format(row.lladdr, ll, sizeof(ll));
	printf("lladdr:    %s\n", ll);
	printf("rn:        0x%08x\n", row.rn);
	printf("la:        0x%08x\n", row.la);
	printf("ifindex:   %u\n", row.ifindex);
	printf("flags:     0x%x\n", row.flags);
	return 0;
}

static int cmd_neigh_list(int fd, uint16_t fam)
{
	char buf[NL_BUF];
	struct nlmsghdr *n = msg_init(buf, fam, IPV8_CMD_NEIGH_LIST);
	struct nlmsghdr *h;
	unsigned int rlen;
	ssize_t r;

	n->nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
	if (nl_send(fd, n))
		return -1;

	for (;;) {
		r = recv(fd, buf, sizeof(buf), 0);
		if (r < 0) {
			fprintf(stderr, "ipv8ctl: recv: %s\n", strerror(errno));
			return -1;
		}
		rlen = (unsigned int)r;
		for (h = (struct nlmsghdr *)buf; NLMSG_OK(h, rlen);
		     h = NLMSG_NEXT(h, rlen)) {
			struct neigh_row row;
			char loc_str[64], ll[18];

			if (h->nlmsg_type == NLMSG_DONE)
				return 0;
			if (h->nlmsg_type == NLMSG_ERROR) {
				fprintf(stderr, "ipv8ctl: neigh list failed\n");
				return -1;
			}
			memset(&row, 0, sizeof(row));
			nl_for_each_attr((const char *)h, h->nlmsg_len,
					 neigh_attr_cb, &row);
			ipv8_addr_format(loc_str, sizeof(loc_str), row.rn,
					 row.la);
			if (!row.has_lladdr)
				continue;
			lladdr_format(row.lladdr, ll, sizeof(ll));
			printf("%s lladdr %s", loc_str, ll);
			if (row.ifindex != 0)
				printf(" dev %u", row.ifindex);
			if (row.flags != 0)
				printf(" flags 0x%x", row.flags);
			printf("\n");
		}
	}
}

/* --- Local interface address subcommands ------------------------------- */

/* Parse "<RN-LA[/len>] [dev <ifname>]" into rn/la/prefix_len/ifindex. */
static int addr_parse_args(int argc, char **argv, struct ipv8_parsed *p,
			   uint32_t *ifindex)
{
	int i;

	if (argc < 1 || !ipv8_prefix_parse(argv[0], p)) {
		fprintf(stderr, "ipv8ctl: invalid locator '%s'\n",
			argc > 0 ? argv[0] : "");
		return -1;
	}
	*ifindex = 0;
	for (i = 1; i < argc; i++) {
		if (strcmp(argv[i], "dev") || i + 1 >= argc) {
			fprintf(stderr, "ipv8ctl: unexpected argument '%s'\n",
				argv[i]);
			return -1;
		}
		*ifindex = if_nametoindex(argv[++i]);
		if (!*ifindex) {
			fprintf(stderr, "ipv8ctl: unknown device '%s'\n",
				argv[i]);
			return -1;
		}
	}
	return 0;
}

static int cmd_addr_add(int fd, uint16_t fam, int argc, char **argv)
{
	char buf[NL_BUF];
	struct nlmsghdr *n;
	struct ipv8_parsed p;
	uint32_t ifindex;

	if (addr_parse_args(argc, argv, &p, &ifindex))
		return -1;

	n = msg_init(buf, fam, IPV8_CMD_ADDR_ADD);
	n->nlmsg_flags |= NLM_F_ACK;
	add_be32(n, IPV8_ATTR_RN, p.rn);
	add_be32(n, IPV8_ATTR_LA, p.la);
	add_u32(n, IPV8_ATTR_PREFIX, p.has_prefix ? p.prefix_len : 32u);
	add_u32(n, IPV8_ATTR_IFINDEX, ifindex);
	if (nl_send(fd, n))
		return -1;
	if (nl_recv(fd, n->nlmsg_seq, buf, sizeof(buf)) < 0)
		return -1;
	printf("addr add %s", argv[0]);
	if (ifindex)
		printf(" dev %u", ifindex);
	printf(": ok\n");
	return 0;
}

static int cmd_addr_del(int fd, uint16_t fam, int argc, char **argv)
{
	char buf[NL_BUF];
	struct nlmsghdr *n;
	struct ipv8_parsed p;
	uint32_t ifindex;

	if (addr_parse_args(argc, argv, &p, &ifindex))
		return -1;

	n = msg_init(buf, fam, IPV8_CMD_ADDR_DEL);
	n->nlmsg_flags |= NLM_F_ACK;
	add_be32(n, IPV8_ATTR_RN, p.rn);
	add_be32(n, IPV8_ATTR_LA, p.la);
	add_u32(n, IPV8_ATTR_PREFIX, p.has_prefix ? p.prefix_len : 32u);
	add_u32(n, IPV8_ATTR_IFINDEX, ifindex);
	if (nl_send(fd, n))
		return -1;
	if (nl_recv(fd, n->nlmsg_seq, buf, sizeof(buf)) < 0)
		return -1;
	printf("addr del %s", argv[0]);
	if (ifindex)
		printf(" dev %u", ifindex);
	printf(": ok\n");
	return 0;
}

struct addr_row {
	uint32_t rn;
	uint32_t la;
	uint32_t prefix_len;
	uint32_t ifindex;
	uint32_t flags;
};

static void addr_attr_cb(uint16_t type, const void *data, size_t len,
			 void *ctx)
{
	struct addr_row *r = ctx;
	uint32_t v;

	if (len < sizeof(v))
		return;
	memcpy(&v, data, sizeof(v));
	switch (type) {
	case IPV8_ATTR_RN:
		r->rn = ntohl(v);
		break;
	case IPV8_ATTR_LA:
		r->la = ntohl(v);
		break;
	case IPV8_ATTR_PREFIX:
		r->prefix_len = v;
		break;
	case IPV8_ATTR_IFINDEX:
		r->ifindex = v;
		break;
	case IPV8_ATTR_FLAGS:
		r->flags = v;
		break;
	default:
		break;
	}
}

static int cmd_addr_list(int fd, uint16_t fam)
{
	char buf[NL_BUF];
	struct nlmsghdr *n = msg_init(buf, fam, IPV8_CMD_ADDR_LIST);
	struct nlmsghdr *h;
	unsigned int rlen;
	ssize_t r;

	n->nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP;
	if (nl_send(fd, n))
		return -1;

	for (;;) {
		r = recv(fd, buf, sizeof(buf), 0);
		if (r < 0) {
			fprintf(stderr, "ipv8ctl: recv: %s\n", strerror(errno));
			return -1;
		}
		rlen = (unsigned int)r;
		for (h = (struct nlmsghdr *)buf; NLMSG_OK(h, rlen);
		     h = NLMSG_NEXT(h, rlen)) {
			struct addr_row row;
			char loc_str[64];

			if (h->nlmsg_type == NLMSG_DONE)
				return 0;
			if (h->nlmsg_type == NLMSG_ERROR) {
				fprintf(stderr, "ipv8ctl: addr list failed\n");
				return -1;
			}
			memset(&row, 0, sizeof(row));
			nl_for_each_attr((const char *)h, h->nlmsg_len,
					 addr_attr_cb, &row);
			ipv8_prefix_format(loc_str, sizeof(loc_str), row.rn,
					   row.la, row.prefix_len);
			printf("%s", loc_str);
			if (row.ifindex != 0)
				printf(" dev %u", row.ifindex);
			if (row.flags != 0)
				printf(" flags 0x%x", row.flags);
			printf("\n");
		}
	}
}

static int cmd_dev_set(int fd, uint16_t fam, int argc, char **argv)
{
	char buf[NL_BUF];
	struct nlmsghdr *n;
	uint32_t ifindex, flags = 0;

	if (argc != 3 || strcmp(argv[1], "outside") != 0) {
		fprintf(stderr, "usage: ipv8ctl dev set <ifname> outside on|off\n");
		return -1;
	}
	ifindex = if_nametoindex(argv[0]);
	if (!ifindex) {
		fprintf(stderr, "ipv8ctl: unknown device '%s'\n", argv[0]);
		return -1;
	}
	if (!strcmp(argv[2], "on"))
		flags |= IPV8_IF_F_OUTSIDE;
	else if (strcmp(argv[2], "off") != 0) {
		fprintf(stderr, "ipv8ctl: expected on|off, got '%s'\n", argv[2]);
		return -1;
	}

	n = msg_init(buf, fam, IPV8_CMD_DEV_SET);
	n->nlmsg_flags |= NLM_F_ACK;
	add_u32(n, IPV8_ATTR_IFINDEX, ifindex);
	add_u32(n, IPV8_ATTR_FLAGS, flags);
	if (nl_send(fd, n))
		return -1;
	if (nl_recv(fd, n->nlmsg_seq, buf, sizeof(buf)) < 0)
		return -1;
	printf("dev %s outside %s: ok\n", argv[0], argv[2]);
	return 0;
}

struct miss_row {
	uint32_t rn;
	uint32_t la;
};

static void miss_attr_cb(uint16_t type, const void *data, size_t len, void *ctx)
{
	struct miss_row *m = ctx;
	uint32_t v;

	if (len < sizeof(v))
		return;
	memcpy(&v, data, sizeof(v));
	if (type == IPV8_ATTR_RN)
		m->rn = ntohl(v);
	else if (type == IPV8_ATTR_LA)
		m->la = ntohl(v);
}

static int cmd_monitor(int fd, uint16_t fam, uint32_t mcast_id,
		       int argc, char **argv)
{
	unsigned long limit = 0, seen = 0;
	char buf[NL_BUF];

	if (!mcast_id) {
		fprintf(stderr, "ipv8ctl: '%s' multicast group not found\n",
			IPV8_MCGRP_EVENTS);
		return -1;
	}
	if (argc >= 1) {
		limit = strtoul(argv[0], NULL, 10);
		if (!limit) {
			fprintf(stderr, "ipv8ctl: bad count '%s'\n", argv[0]);
			return -1;
		}
	}
	if (setsockopt(fd, SOL_NETLINK, NETLINK_ADD_MEMBERSHIP,
		       &mcast_id, sizeof(mcast_id)) < 0) {
		fprintf(stderr, "ipv8ctl: NETLINK_ADD_MEMBERSHIP: %s\n",
			strerror(errno));
		return -1;
	}

	for (;;) {
		struct nlmsghdr *h;
		unsigned int rlen;
		ssize_t r = recv(fd, buf, sizeof(buf), 0);

		if (r < 0) {
			fprintf(stderr, "ipv8ctl: recv: %s\n", strerror(errno));
			return -1;
		}
		rlen = (unsigned int)r;
		for (h = (struct nlmsghdr *)buf; NLMSG_OK(h, rlen);
		     h = NLMSG_NEXT(h, rlen)) {
			const struct genlmsghdr *g;
			struct miss_row m = {0};
			char loc[IPV8_ADDR_STR_MAX];

			if (h->nlmsg_type != fam ||
			    h->nlmsg_len < NLMSG_HDRLEN + GENL_HDRLEN)
				continue;
			g = (const struct genlmsghdr *)NLMSG_DATA(h);
			if (g->cmd != IPV8_CMD_RN_MISS)
				continue;
			nl_for_each_attr((const char *)h, h->nlmsg_len,
					 miss_attr_cb, &m);
			ipv8_addr_format(loc, sizeof(loc), m.rn, m.la);
			printf("rn-miss %s\n", loc);
			fflush(stdout);
			seen++;
			if (limit && seen >= limit)
				return 0;
		}
	}
}

int main(int argc, char **argv)
{
	int fd, fam, rc;

	if (argc < 2 || !strcmp(argv[1], "-h") || !strcmp(argv[1], "--help")) {
		usage();
		return argc < 2 ? 1 : 0;
	}
	if (!strcmp(argv[1], "addr") && argc >= 3 && !strcmp(argv[2], "parse"))
		return cmd_addr_parse(argc - 3, argv + 3) ? 1 : 0;
	if (!strcmp(argv[1], "addr") && argc >= 3 && !strcmp(argv[2], "list")) {
		fd = nl_open();
		if (fd < 0)
			return 1;
		fam = genl_family_id(fd);
		if (fam < 0) {
			close(fd);
			return 1;
		}
		rc = cmd_addr_list(fd, (uint16_t)fam);
		close(fd);
		return rc ? 1 : 0;
	}

	fd = nl_open();
	if (fd < 0)
		return 1;
	fam = genl_family_id(fd);
	if (fam < 0) {
		close(fd);
		return 1;
	}

	if (!strcmp(argv[1], "route") && argc >= 3 && !strcmp(argv[2], "add"))
		rc = cmd_route_add(fd, (uint16_t)fam, argc - 3, argv + 3);
	else if (!strcmp(argv[1], "route") && argc >= 3 && !strcmp(argv[2], "del"))
		rc = cmd_route_del(fd, (uint16_t)fam, argc - 3, argv + 3);
	else if (!strcmp(argv[1], "route") && argc >= 3 && !strcmp(argv[2], "get"))
		rc = cmd_route_get(fd, (uint16_t)fam, argc - 3, argv + 3);
	else if (!strcmp(argv[1], "route") && argc >= 3 && !strcmp(argv[2], "list"))
		rc = cmd_route_list(fd, (uint16_t)fam);
	else if (!strcmp(argv[1], "neigh") && argc >= 4 && !strcmp(argv[2], "add"))
		rc = cmd_neigh_add(fd, (uint16_t)fam, argc - 3, argv + 3);
	else if (!strcmp(argv[1], "neigh") && argc >= 3 && !strcmp(argv[2], "del"))
		rc = cmd_neigh_del(fd, (uint16_t)fam, argc - 3, argv + 3);
	else if (!strcmp(argv[1], "neigh") && argc >= 3 && !strcmp(argv[2], "get"))
		rc = cmd_neigh_get(fd, (uint16_t)fam, argc - 3, argv + 3);
	else if (!strcmp(argv[1], "neigh") && argc >= 3 && !strcmp(argv[2], "list"))
		rc = cmd_neigh_list(fd, (uint16_t)fam);
	else if (!strcmp(argv[1], "addr") && argc >= 4 && !strcmp(argv[2], "add"))
		rc = cmd_addr_add(fd, (uint16_t)fam, argc - 3, argv + 3);
	else if (!strcmp(argv[1], "addr") && argc >= 4 && !strcmp(argv[2], "del"))
		rc = cmd_addr_del(fd, (uint16_t)fam, argc - 3, argv + 3);
	else if (!strcmp(argv[1], "dev") && argc >= 4 && !strcmp(argv[2], "set"))
		rc = cmd_dev_set(fd, (uint16_t)fam, argc - 3, argv + 3);
	else if (!strcmp(argv[1], "monitor")) {
		uint32_t mcast_id = 0;

		if (genl_family_info(fd, &mcast_id) < 0)
			rc = -1;
		else
			rc = cmd_monitor(fd, (uint16_t)fam, mcast_id,
					 argc - 2, argv + 2);
	} else if (!strcmp(argv[1], "stats") && argc == 2)
		rc = cmd_stats(fd, (uint16_t)fam);
	else {
		usage();
		rc = -1;
	}

	close(fd);
	return rc ? 1 : 0;
}
