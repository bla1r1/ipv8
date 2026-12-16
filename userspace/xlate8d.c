// SPDX-License-Identifier: GPL-2.0
/*
 * xlate8d - XLATE8 Border & RN-Miss Upcall Daemon (draft-thain-ipv8-04 §7.4).
 *
 * Subscribes to IPV8_MCGRP_EVENTS ("events") from ipv8.ko, resolves
 * IPV8_CMD_RN_MISS notifications against configured RN reachability rules,
 * installs routes via Generic Netlink, and enforces outside border policy.
 */
#define _POSIX_C_SOURCE 200809L
#include "nl8.h"
#include "xlate8_core.h"

#include <arpa/inet.h>
#include <errno.h>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <net/if.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>

#define MAX_RULES	64

struct xlate8_rule {
	struct ipv8_parsed	pfx;
	uint32_t		ifindex;
	uint32_t		fwd_mode;
	uint32_t		gw_la;
	uint32_t		tunnel_v4;
};

static volatile sig_atomic_t g_stop = 0;

static void on_sig(int sig)
{
	(void)sig;
	g_stop = 1;
}

static bool parse_rule(const char *spec, struct xlate8_rule *r)
{
	char copy[256];
	char *tok, *save = NULL;

	memset(r, 0, sizeof(*r));
	r->fwd_mode = IPV8_FWD_NATIVE;
	snprintf(copy, sizeof(copy), "%s", spec);

	tok = strtok_r(copy, ",", &save);
	if (!tok || !ipv8_route_prefix_parse(tok, &r->pfx))
		return false;

	while ((tok = strtok_r(NULL, ",", &save)) != NULL) {
		if (strncmp(tok, "dev=", 4) == 0) {
			r->ifindex = if_nametoindex(tok + 4);
			if (r->ifindex == 0)
				return false;
		} else if (strncmp(tok, "via4=", 5) == 0) {
			if (!ipv8_la_parse(tok + 5, &r->tunnel_v4))
				return false;
		} else if (strncmp(tok, "gw=", 3) == 0) {
			if (!ipv8_la_parse(tok + 3, &r->gw_la))
				return false;
		} else if (strcmp(tok, "mode=vrf") == 0) {
			r->fwd_mode = IPV8_FWD_VRF;
		} else if (strcmp(tok, "mode=native") == 0) {
			r->fwd_mode = IPV8_FWD_NATIVE;
		} else {
			return false;
		}
	}
	return true;
}

static const struct xlate8_rule *match_rule(const struct xlate8_rule *rules,
					    size_t n, uint32_t rn, uint32_t la)
{
	size_t i;

	for (i = 0; i < n; i++) {
		const struct xlate8_rule *r = &rules[i];
		uint32_t la_mask = r->pfx.prefix_len == 0 ? 0u :
			(0xFFFFFFFFu << (32u - r->pfx.prefix_len));

		if ((rn & r->pfx.rn_mask) != (r->pfx.rn & r->pfx.rn_mask))
			continue;
		if ((la & la_mask) != (r->pfx.la & la_mask))
			continue;
		return r;
	}
	return NULL;
}

static bool parse_mac(const char *s, uint8_t mac[6])
{
	unsigned int b[6];
	int i;

	if (sscanf(s, "%x:%x:%x:%x:%x:%x",
		   &b[0], &b[1], &b[2], &b[3], &b[4], &b[5]) != 6)
		return false;
	for (i = 0; i < 6; i++) {
		if (b[i] > 0xFFu)
			return false;
		mac[i] = (uint8_t)b[i];
	}
	return true;
}

static int open_pkt_sock(uint32_t ifindex, uint16_t proto_host)
{
	struct sockaddr_ll sll;
	int fd;

	fd = socket(AF_PACKET, SOCK_DGRAM, htons(proto_host));
	if (fd < 0)
		return -1;
	memset(&sll, 0, sizeof(sll));
	sll.sll_family = AF_PACKET;
	sll.sll_protocol = htons(proto_host);
	sll.sll_ifindex = (int)ifindex;
	if (bind(fd, (struct sockaddr *)&sll, sizeof(sll)) < 0) {
		close(fd);
		return -1;
	}
	return fd;
}

static void usage(void)
{
	fprintf(stderr,
		"usage: xlate8d [--outside <ifname>]... "
		"[--rule <RN-LA/len>,dev=<if>,via4=<ip>,gw=<ip>,mode=native|vrf]... "
		"[--handle <cli_ip>,<handle_ip>,<RN-LA>]... "
		"[--bridge <v4_if>,<v8_if>,<own_rn>,<v8_dst_mac>,<v4_dst_mac>] "
		"[--max-events <n>]\n");
}

int main(int argc, char **argv)
{
	struct nl8_ctx nl;
	struct xlate8_table xtbl;
	struct xlate8_rule rules[MAX_RULES];
	size_t nrules = 0;
	long max_events = -1;
	long handled = 0;
	bool bridge_on = false;
	uint32_t v4_if = 0, v8_if = 0, own_rn = 0;
	uint8_t v8_dst_mac[6], v4_dst_mac[6];
	int fd_v4 = -1, fd_v8 = -1;
	int i, rc;

	xlate8_table_init(&xtbl, 0);
	if (nl8_open(&nl) < 0) {
		fprintf(stderr, "xlate8d: failed to open ipv8 genetlink\n");
		return 1;
	}

	for (i = 1; i < argc; i++) {
		if (strcmp(argv[i], "--outside") == 0 && i + 1 < argc) {
			uint32_t ifidx = if_nametoindex(argv[++i]);

			if (ifidx == 0) {
				fprintf(stderr, "xlate8d: unknown dev %s\n",
					argv[i]);
				nl8_close(&nl);
				return 1;
			}
			rc = nl8_dev_set_outside(&nl, ifidx, true);
			if (rc < 0) {
				fprintf(stderr, "xlate8d: dev set failed: %s\n",
					strerror(-rc));
				nl8_close(&nl);
				return 1;
			}
		} else if (strcmp(argv[i], "--rule") == 0 && i + 1 < argc) {
			if (nrules >= MAX_RULES ||
			    !parse_rule(argv[++i], &rules[nrules])) {
				fprintf(stderr, "xlate8d: bad rule %s\n",
					argv[i]);
				nl8_close(&nl);
				return 2;
			}
			nrules++;
		} else if (strcmp(argv[i], "--handle") == 0 && i + 1 < argc) {
			char copy[256], *c1, *c2, *c3, *save = NULL;
			uint32_t cli_ip, h_ip, t_rn, t_la;

			snprintf(copy, sizeof(copy), "%s", argv[++i]);
			c1 = strtok_r(copy, ",", &save);
			c2 = strtok_r(NULL, ",", &save);
			c3 = strtok_r(NULL, ",", &save);
			if (!c1 || !c2 || !c3 ||
			    !ipv8_la_parse(c1, &cli_ip) ||
			    !ipv8_la_parse(c2, &h_ip) ||
			    !ipv8_addr_parse(c3, &t_rn, &t_la) ||
			    !xlate8_bind_4to8(&xtbl, cli_ip, h_ip,
					      t_rn, t_la)) {
				fprintf(stderr, "xlate8d: bad handle\n");
				nl8_close(&nl);
				return 2;
			}
		} else if (strcmp(argv[i], "--bridge") == 0 && i + 1 < argc) {
			char copy[256], *b1, *b2, *b3, *b4, *b5, *save = NULL;
			char tmp[64];
			uint32_t dummy;

			snprintf(copy, sizeof(copy), "%s", argv[++i]);
			b1 = strtok_r(copy, ",", &save);
			b2 = strtok_r(NULL, ",", &save);
			b3 = strtok_r(NULL, ",", &save);
			b4 = strtok_r(NULL, ",", &save);
			b5 = strtok_r(NULL, ",", &save);
			if (!b1 || !b2 || !b3 || !b4 || !b5) {
				usage();
				nl8_close(&nl);
				return 2;
			}
			v4_if = if_nametoindex(b1);
			v8_if = if_nametoindex(b2);
			snprintf(tmp, sizeof(tmp), "%s-0.0.0.0", b3);
			if (!v4_if || !v8_if ||
			    !ipv8_addr_parse(tmp, &own_rn, &dummy) ||
			    !parse_mac(b4, v8_dst_mac) ||
			    !parse_mac(b5, v4_dst_mac)) {
				fprintf(stderr, "xlate8d: bad bridge spec\n");
				nl8_close(&nl);
				return 2;
			}
			bridge_on = true;
		} else if (strcmp(argv[i], "--max-events") == 0 && i + 1 < argc) {
			max_events = strtol(argv[++i], NULL, 10);
		} else {
			usage();
			nl8_close(&nl);
			return 2;
		}
	}

	if (bridge_on) {
		fd_v4 = open_pkt_sock(v4_if, ETH_P_IP);
		fd_v8 = open_pkt_sock(v8_if, ETH_P_IPV8);
		if (fd_v4 < 0 || fd_v8 < 0) {
			perror("xlate8d: packet socket");
			if (fd_v4 >= 0)
				close(fd_v4);
			if (fd_v8 >= 0)
				close(fd_v8);
			nl8_close(&nl);
			return 1;
		}
	}

	rc = nl8_subscribe_events(&nl);
	if (rc < 0) {
		fprintf(stderr, "xlate8d: subscribe events failed: %s\n",
			strerror(-rc));
		if (fd_v4 >= 0)
			close(fd_v4);
		if (fd_v8 >= 0)
			close(fd_v8);
		nl8_close(&nl);
		return 1;
	}

	signal(SIGINT, on_sig);
	signal(SIGTERM, on_sig);
	setvbuf(stdout, NULL, _IOLBF, 0);
	printf("xlate8d: ready (rules=%zu bridge=%d)\n",
	       nrules, bridge_on ? 1 : 0);

	while (!g_stop && (max_events < 0 || handled < max_events)) {
		struct pollfd pfds[3];
		nfds_t nfds = 1;
		int prc;

		pfds[0].fd = nl.fd;
		pfds[0].events = POLLIN;
		pfds[0].revents = 0;
		if (bridge_on) {
			pfds[1].fd = fd_v4;
			pfds[1].events = POLLIN;
			pfds[1].revents = 0;
			pfds[2].fd = fd_v8;
			pfds[2].events = POLLIN;
			pfds[2].revents = 0;
			nfds = 3;
		}

		prc = poll(pfds, nfds, 500);
		if (prc == 0)
			continue;
		if (prc < 0) {
			if (errno == EINTR)
				continue;
			break;
		}

		if (pfds[0].revents & POLLIN) {
			struct nl8_rn_miss_event ev;
			const struct xlate8_rule *r;
			char dst_buf[IPV8_ADDR_STR_MAX];

			if (nl8_recv_rn_miss(&nl, &ev, 0) == 0) {
				ipv8_addr_format(dst_buf, sizeof(dst_buf),
						 ev.dst_rn, ev.dst_la);
				r = match_rule(rules, nrules,
					       ev.dst_rn, ev.dst_la);
				if (!r) {
					printf("xlate8d: rn_miss %s (no rule)\n",
					       dst_buf);
				} else {
					rc = nl8_route_add(&nl, r->pfx.rn,
							   r->pfx.rn_mask,
							   r->pfx.la,
							   r->pfx.prefix_len,
							   r->ifindex,
							   r->fwd_mode,
							   r->gw_la,
							   r->tunnel_v4, 0);
					printf("xlate8d: rn_miss %s -> installed route (rc=%d)\n",
					       dst_buf, rc);
				}
				handled++;
			}
		}

		if (bridge_on && (pfds[1].revents & POLLIN)) {
			uint8_t rx[2048], tx[2064];
			struct sockaddr_ll from, to;
			socklen_t flen = sizeof(from);
			ssize_t n = recvfrom(fd_v4, rx, sizeof(rx), 0,
					     (struct sockaddr *)&from, &flen);
			size_t tlen = 0;

			if (n > 0 && from.sll_pkttype != PACKET_OUTGOING &&
			    xlate8_rewrite_4to8(&xtbl, own_rn, rx, (size_t)n,
						tx, sizeof(tx), &tlen) == 0) {
				memset(&to, 0, sizeof(to));
				to.sll_family = AF_PACKET;
				to.sll_protocol = htons(ETH_P_IPV8);
				to.sll_ifindex = (int)v8_if;
				to.sll_halen = 6;
				memcpy(to.sll_addr, v8_dst_mac, 6);
				(void)sendto(fd_v8, tx, tlen, 0,
					     (struct sockaddr *)&to,
					     sizeof(to));
				printf("xlate8d: 4->8 translated %zu bytes\n",
				       tlen);
				handled++;
			}
		}

		if (bridge_on && (pfds[2].revents & POLLIN)) {
			uint8_t rx[2064], tx[2048];
			struct sockaddr_ll from, to;
			socklen_t flen = sizeof(from);
			ssize_t n = recvfrom(fd_v8, rx, sizeof(rx), 0,
					     (struct sockaddr *)&from, &flen);
			size_t tlen = 0;

			if (n > 0 && from.sll_pkttype != PACKET_OUTGOING &&
			    xlate8_rewrite_8to4(&xtbl, false, rx, (size_t)n,
						tx, sizeof(tx), &tlen) == 0) {
				memset(&to, 0, sizeof(to));
				to.sll_family = AF_PACKET;
				to.sll_protocol = htons(ETH_P_IP);
				to.sll_ifindex = (int)v4_if;
				to.sll_halen = 6;
				memcpy(to.sll_addr, v4_dst_mac, 6);
				(void)sendto(fd_v4, tx, tlen, 0,
					     (struct sockaddr *)&to,
					     sizeof(to));
				printf("xlate8d: 8->4 translated %zu bytes\n",
				       tlen);
				handled++;
			}
		}
	}

	if (fd_v4 >= 0)
		close(fd_v4);
	if (fd_v8 >= 0)
		close(fd_v8);
	nl8_close(&nl);
	return 0;
}
