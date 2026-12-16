// SPDX-License-Identifier: GPL-2.0
/* BGP8 Route Control & Interoperation core (draft-thain-ipv8-04 section 8.6). */
#define _POSIX_C_SOURCE 200809L
#include "bgp8_core.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void bgp8_rib_init(struct bgp8_rib *rib)
{
	memset(rib, 0, sizeof(*rib));
}

static bool bgp8_same_pfx(const struct ipv8_parsed *a,
			  const struct ipv8_parsed *b)
{
	return a->rn == b->rn && a->rn_mask == b->rn_mask &&
	       a->la == b->la && a->prefix_len == b->prefix_len;
}

bool bgp8_rib_apply(struct bgp8_rib *rib, const struct bgp8_route *msg)
{
	size_t i;
	int free_slot = -1;

	if (!rib || !msg)
		return false;

	if (msg->withdraw) {
		bool removed = false;

		for (i = 0; i < BGP8_MAX_ROUTES; i++) {
			struct bgp8_route *r = &rib->routes[i];

			if (r->active && bgp8_same_pfx(&r->pfx, &msg->pfx) &&
			    r->next_hop_v4 == msg->next_hop_v4) {
				r->active = false;
				removed = true;
			}
		}
		return removed;
	}

	for (i = 0; i < BGP8_MAX_ROUTES; i++) {
		struct bgp8_route *r = &rib->routes[i];

		if (!r->active) {
			if (free_slot < 0)
				free_slot = (int)i;
			continue;
		}
		if (bgp8_same_pfx(&r->pfx, &msg->pfx) &&
		    r->next_hop_v4 == msg->next_hop_v4) {
			*r = *msg;
			r->active = true;
			r->withdraw = false;
			return true;
		}
	}

	if (free_slot < 0)
		return false;

	rib->routes[free_slot] = *msg;
	rib->routes[free_slot].active = true;
	rib->routes[free_slot].withdraw = false;
	return true;
}

static bool bgp8_better(const struct bgp8_route *cand,
			const struct bgp8_route *cur)
{
	if (!cur)
		return true;
	if (cand->as_path_len != cur->as_path_len)
		return cand->as_path_len < cur->as_path_len;
	if (cand->med != cur->med)
		return cand->med < cur->med;
	return cand->next_hop_v4 < cur->next_hop_v4;
}

const struct bgp8_route *bgp8_rib_best(const struct bgp8_rib *rib, uint32_t rn,
				       uint32_t rn_mask, uint32_t la,
				       uint32_t prefix_len)
{
	const struct bgp8_route *best = NULL;
	struct ipv8_parsed target;
	size_t i;

	memset(&target, 0, sizeof(target));
	target.rn = rn;
	target.rn_mask = rn_mask;
	target.la = la;
	target.prefix_len = prefix_len;

	for (i = 0; i < BGP8_MAX_ROUTES; i++) {
		const struct bgp8_route *r = &rib->routes[i];

		if (!r->active || !bgp8_same_pfx(&r->pfx, &target))
			continue;
		if (bgp8_better(r, best))
			best = r;
	}
	return best;
}

size_t bgp8_format_vpnv4_rd(char *buf, size_t cap, uint32_t rn)
{
	int n;

	if (!buf || cap == 0)
		return 0;
	n = snprintf(buf, cap, "%u:65535", rn);
	return (n > 0 && (size_t)n < cap) ? (size_t)n : 0;
}

size_t bgp8_format_large_comm(char *buf, size_t cap, uint32_t asn, uint32_t rn)
{
	int n;

	if (!buf || cap == 0)
		return 0;
	n = snprintf(buf, cap, "%u:8:%u", asn, rn);
	return (n > 0 && (size_t)n < cap) ? (size_t)n : 0;
}

static const char *mode_to_str(enum bgp8_encap_mode m)
{
	switch (m) {
	case BGP8_MODE_NATIVE:
		return "native";
	case BGP8_MODE_VPNV4:
		return "vpnv4";
	case BGP8_MODE_LARGE_COMM:
		return "large-comm";
	}
	return "vpnv4";
}

static bool str_to_mode(const char *s, enum bgp8_encap_mode *m)
{
	if (strcmp(s, "native") == 0) {
		*m = BGP8_MODE_NATIVE;
		return true;
	}
	if (strcmp(s, "vpnv4") == 0) {
		*m = BGP8_MODE_VPNV4;
		return true;
	}
	if (strcmp(s, "large-comm") == 0) {
		*m = BGP8_MODE_LARGE_COMM;
		return true;
	}
	return false;
}

size_t bgp8_msg_format(char *buf, size_t cap, const struct bgp8_route *msg)
{
	char pfx[IPV8_ADDR_STR_MAX];
	char nh[32];
	int n;

	if (!buf || cap == 0 || !msg)
		return 0;
	if (!ipv8_route_prefix_format(pfx, sizeof(pfx), msg->pfx.rn,
				      msg->pfx.rn_mask, msg->pfx.la,
				      msg->pfx.prefix_len))
		return 0;
	if (!ipv8_la_format(nh, sizeof(nh), msg->next_hop_v4))
		return 0;

	if (msg->withdraw) {
		n = snprintf(buf, cap, "WITHDRAW %s nh4=%s\n", pfx, nh);
	} else {
		n = snprintf(buf, cap,
			     "UPDATE %s %s nh4=%s asn=%u aslen=%u med=%u\n",
			     mode_to_str(msg->mode), pfx, nh,
			     msg->asn, msg->as_path_len, msg->med);
	}
	return (n > 0 && (size_t)n < cap) ? (size_t)n : 0;
}

bool bgp8_msg_parse(const char *line, struct bgp8_route *out)
{
	char copy[512];
	char *tok, *save = NULL;

	if (!line || !out)
		return false;
	memset(out, 0, sizeof(*out));
	snprintf(copy, sizeof(copy), "%s", line);
	copy[strcspn(copy, "\r\n")] = '\0';

	tok = strtok_r(copy, " \t", &save);
	if (!tok)
		return false;

	if (strcmp(tok, "WITHDRAW") == 0) {
		out->withdraw = true;
		tok = strtok_r(NULL, " \t", &save);
		if (!tok || !ipv8_route_prefix_parse(tok, &out->pfx))
			return false;
	} else if (strcmp(tok, "UPDATE") == 0) {
		out->withdraw = false;
		tok = strtok_r(NULL, " \t", &save);
		if (!tok || !str_to_mode(tok, &out->mode))
			return false;
		tok = strtok_r(NULL, " \t", &save);
		if (!tok || !ipv8_route_prefix_parse(tok, &out->pfx))
			return false;
	} else {
		return false;
	}

	while ((tok = strtok_r(NULL, " \t", &save)) != NULL) {
		if (strncmp(tok, "nh4=", 4) == 0) {
			if (!ipv8_la_parse(tok + 4, &out->next_hop_v4))
				return false;
		} else if (strncmp(tok, "asn=", 4) == 0) {
			out->asn = (uint32_t)strtoul(tok + 4, NULL, 10);
		} else if (strncmp(tok, "aslen=", 6) == 0) {
			out->as_path_len = (uint32_t)strtoul(tok + 6, NULL, 10);
		} else if (strncmp(tok, "med=", 4) == 0) {
			out->med = (uint32_t)strtoul(tok + 4, NULL, 10);
		}
	}
	return out->next_hop_v4 != 0;
}
