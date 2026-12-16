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

#include <errno.h>
#include <net/if.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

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

static void usage(void)
{
	fprintf(stderr,
		"usage: xlate8d [--outside <ifname>]... "
		"[--rule <RN-LA/len>,dev=<if>,via4=<ip>,gw=<ip>,mode=native|vrf]... "
		"[--max-events <n>]\n");
}

int main(int argc, char **argv)
{
	struct nl8_ctx nl;
	struct xlate8_rule rules[MAX_RULES];
	size_t nrules = 0;
	long max_events = -1;
	long handled = 0;
	int i, rc;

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
		} else if (strcmp(argv[i], "--max-events") == 0 && i + 1 < argc) {
			max_events = strtol(argv[++i], NULL, 10);
		} else {
			usage();
			nl8_close(&nl);
			return 2;
		}
	}

	rc = nl8_subscribe_events(&nl);
	if (rc < 0) {
		fprintf(stderr, "xlate8d: subscribe events failed: %s\n",
			strerror(-rc));
		nl8_close(&nl);
		return 1;
	}

	signal(SIGINT, on_sig);
	signal(SIGTERM, on_sig);
	setvbuf(stdout, NULL, _IOLBF, 0);
	printf("xlate8d: ready (rules=%zu)\n", nrules);

	while (!g_stop && (max_events < 0 || handled < max_events)) {
		struct nl8_rn_miss_event ev;
		const struct xlate8_rule *r;
		char dst_buf[IPV8_ADDR_STR_MAX];

		rc = nl8_recv_rn_miss(&nl, &ev, 500);
		if (rc == -ETIMEDOUT)
			continue;
		if (rc < 0)
			break;

		ipv8_addr_format(dst_buf, sizeof(dst_buf),
				 ev.dst_rn, ev.dst_la);
		r = match_rule(rules, nrules, ev.dst_rn, ev.dst_la);
		if (!r) {
			printf("xlate8d: rn_miss %s (no rule)\n", dst_buf);
			handled++;
			continue;
		}

		rc = nl8_route_add(&nl, r->pfx.rn, r->pfx.rn_mask,
				   r->pfx.la, r->pfx.prefix_len, r->ifindex,
				   r->fwd_mode, r->gw_la, r->tunnel_v4, 0);
		printf("xlate8d: rn_miss %s -> installed route (rc=%d)\n",
		       dst_buf, rc);
		handled++;
	}

	nl8_close(&nl);
	return 0;
}
