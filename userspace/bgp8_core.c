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
	if (cand->cost_factor != 0 && cur->cost_factor != 0 &&
	    cand->cost_factor != cur->cost_factor)
		return cand->cost_factor < cur->cost_factor;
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
		} else if (strncmp(tok, "cf=", 3) == 0) {
			out->cost_factor = (uint32_t)strtoul(tok + 3, NULL, 10);
		}
	}
	return out->next_hop_v4 != 0;
}

static void rfc_put_be16(uint8_t *p, uint16_t v)
{
	p[0] = (uint8_t)(v >> 8);
	p[1] = (uint8_t)(v & 0xFFu);
}

static uint16_t rfc_get_be16(const uint8_t *p)
{
	return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

static void rfc_put_be32(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)((v >> 24) & 0xFFu);
	p[1] = (uint8_t)((v >> 16) & 0xFFu);
	p[2] = (uint8_t)((v >> 8) & 0xFFu);
	p[3] = (uint8_t)(v & 0xFFu);
}

static uint32_t rfc_get_be32(const uint8_t *p)
{
	return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
	       ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static void rfc_init_hdr(uint8_t *buf, uint16_t total_len, uint8_t type)
{
	memset(buf, 0xFF, 16);
	rfc_put_be16(buf + 16, total_len);
	buf[18] = type;
}

static bool rfc_check_hdr(const uint8_t *buf, size_t len, uint8_t want_type,
			  uint16_t *out_len)
{
	size_t i;
	uint16_t mlen;

	if (!buf || len < BGP8_RFC_HDR_LEN)
		return false;
	for (i = 0; i < 16; i++) {
		if (buf[i] != 0xFFu)
			return false;
	}
	mlen = rfc_get_be16(buf + 16);
	if (mlen < BGP8_RFC_HDR_LEN || mlen > len || buf[18] != want_type)
		return false;
	*out_len = mlen;
	return true;
}

size_t bgp8_rfc_encode_keepalive(uint8_t *buf, size_t cap)
{
	if (!buf || cap < BGP8_RFC_HDR_LEN)
		return 0;
	rfc_init_hdr(buf, BGP8_RFC_HDR_LEN, BGP8_RFC_KEEPALIVE);
	return BGP8_RFC_HDR_LEN;
}

size_t bgp8_rfc_encode_open(uint8_t *buf, size_t cap, uint16_t asn,
			    uint32_t bgp_id, bool cap_mp_ipv8,
			    bool cap_bgp8x)
{
	size_t opt_pos = BGP8_RFC_HDR_LEN + 10;
	size_t pos = opt_pos;

	if (!buf || cap < opt_pos + 16)
		return 0;
	buf[BGP8_RFC_HDR_LEN + 0] = 4; /* BGP-4 */
	rfc_put_be16(buf + BGP8_RFC_HDR_LEN + 1, asn);
	rfc_put_be16(buf + BGP8_RFC_HDR_LEN + 3, 90); /* Hold Time */
	rfc_put_be32(buf + BGP8_RFC_HDR_LEN + 5, bgp_id);

	if (cap_mp_ipv8) {
		/* Optional param 2 (Capabilities): code 1 (MP-BGP), len 4 */
		buf[pos++] = 2;
		buf[pos++] = 6;
		buf[pos++] = 1;
		buf[pos++] = 4;
		rfc_put_be16(buf + pos, 1); /* AFI=1 */
		pos += 2;
		buf[pos++] = 0;
		buf[pos++] = 128; /* SAFI=128 (VPNv4) */
	}
	if (cap_bgp8x) {
		buf[pos++] = 2;
		buf[pos++] = 2;
		buf[pos++] = 250; /* BGP8x Cost Factor capability */
		buf[pos++] = 0;
	}
	buf[BGP8_RFC_HDR_LEN + 9] = (uint8_t)(pos - opt_pos);
	rfc_init_hdr(buf, (uint16_t)pos, BGP8_RFC_OPEN);
	return pos;
}

bool bgp8_rfc_decode_open(const uint8_t *buf, size_t len, uint16_t *asn,
			  uint32_t *bgp_id, bool *cap_mp_ipv8,
			  bool *cap_bgp8x)
{
	uint16_t mlen = 0;
	size_t opt_len, pos, end;

	if (!rfc_check_hdr(buf, len, BGP8_RFC_OPEN, &mlen) ||
	    mlen < BGP8_RFC_HDR_LEN + 10)
		return false;
	if (buf[BGP8_RFC_HDR_LEN] != 4)
		return false;
	if (asn)
		*asn = rfc_get_be16(buf + BGP8_RFC_HDR_LEN + 1);
	if (bgp_id)
		*bgp_id = rfc_get_be32(buf + BGP8_RFC_HDR_LEN + 5);
	if (cap_mp_ipv8)
		*cap_mp_ipv8 = false;
	if (cap_bgp8x)
		*cap_bgp8x = false;

	opt_len = buf[BGP8_RFC_HDR_LEN + 9];
	pos = BGP8_RFC_HDR_LEN + 10;
	end = pos + opt_len;
	if (end > mlen)
		return false;
	while (pos + 2 <= end) {
		uint8_t ptype = buf[pos++];
		uint8_t plen = buf[pos++];

		if (pos + plen > end)
			return false;
		if (ptype == 2 && plen >= 2) {
			uint8_t ccode = buf[pos];

			if (ccode == 1 && cap_mp_ipv8)
				*cap_mp_ipv8 = true;
			else if (ccode == 250 && cap_bgp8x)
				*cap_bgp8x = true;
		}
		pos += plen;
	}
	return true;
}

size_t bgp8_rfc_encode_update(uint8_t *buf, size_t cap,
			      const struct bgp8_route *msg)
{
	size_t pos = BGP8_RFC_HDR_LEN;
	size_t pa_len_off, pa_start, pa_len;
	size_t pbytes;

	if (!buf || !msg || cap < 128)
		return 0;

	pbytes = (msg->pfx.prefix_len + 7u) / 8u;
	if (msg->withdraw) {
		rfc_put_be16(buf + pos, (uint16_t)(1 + pbytes));
		pos += 2;
		buf[pos++] = (uint8_t)msg->pfx.prefix_len;
		if (pbytes > 0) {
			uint8_t tmp[4];

			rfc_put_be32(tmp, msg->pfx.la);
			memcpy(buf + pos, tmp, pbytes);
			pos += pbytes;
		}
		rfc_put_be16(buf + pos, 0); /* Total Path Attr Len = 0 */
		pos += 2;
		rfc_init_hdr(buf, (uint16_t)pos, BGP8_RFC_UPDATE);
		return pos;
	}

	/* Withdrawn Routes Length = 0 */
	rfc_put_be16(buf + pos, 0);
	pos += 2;
	pa_len_off = pos;
	pos += 2;
	pa_start = pos;

	/* ORIGIN (type 1, len 1, IGP=0) */
	buf[pos++] = 0x40;
	buf[pos++] = 1;
	buf[pos++] = 1;
	buf[pos++] = 0;

	/* AS_PATH (type 2, 1 segment of as_path_len 2-byte ASNs) */
	{
		uint32_t n = msg->as_path_len ? msg->as_path_len : 1;
		uint32_t k;

		if (n > 8)
			n = 8;
		buf[pos++] = 0x40;
		buf[pos++] = 2;
		buf[pos++] = (uint8_t)(2 + 2 * n);
		buf[pos++] = 2; /* AS_SEQUENCE */
		buf[pos++] = (uint8_t)n;
		for (k = 0; k < n; k++) {
			rfc_put_be16(buf + pos, (uint16_t)(msg->asn & 0xFFFFu));
			pos += 2;
		}
	}

	/* NEXT_HOP (type 3, len 4) */
	buf[pos++] = 0x40;
	buf[pos++] = 3;
	buf[pos++] = 4;
	rfc_put_be32(buf + pos, msg->next_hop_v4);
	pos += 4;

	/* LARGE_COMMUNITIES (RFC 8092, type 32, len 12): <ASN, 8, RN> */
	buf[pos++] = 0xC0;
	buf[pos++] = 32;
	buf[pos++] = 12;
	rfc_put_be32(buf + pos, msg->asn);
	pos += 4;
	rfc_put_be32(buf + pos, 8u);
	pos += 4;
	rfc_put_be32(buf + pos, msg->pfx.rn);
	pos += 4;

	/* Optional BGP8x Cost Factor (type 250, len 4) */
	if (msg->cost_factor != 0) {
		buf[pos++] = 0xC0;
		buf[pos++] = 250;
		buf[pos++] = 4;
		rfc_put_be32(buf + pos, msg->cost_factor);
		pos += 4;
	}

	pa_len = pos - pa_start;
	rfc_put_be16(buf + pa_len_off, (uint16_t)pa_len);

	/* NLRI */
	buf[pos++] = (uint8_t)msg->pfx.prefix_len;
	if (pbytes > 0) {
		uint8_t tmp[4];

		rfc_put_be32(tmp, msg->pfx.la);
		memcpy(buf + pos, tmp, pbytes);
		pos += pbytes;
	}

	rfc_init_hdr(buf, (uint16_t)pos, BGP8_RFC_UPDATE);
	return pos;
}

bool bgp8_rfc_decode_update(const uint8_t *buf, size_t len,
			    struct bgp8_route *out)
{
	uint16_t mlen = 0, wlen, palen;
	size_t pos, pa_end;

	if (!out || !rfc_check_hdr(buf, len, BGP8_RFC_UPDATE, &mlen))
		return false;
	memset(out, 0, sizeof(*out));
	out->pfx.rn_mask = 0xFFFFFFFFu;
	out->pfx.has_prefix = true;
	out->mode = BGP8_MODE_LARGE_COMM;

	pos = BGP8_RFC_HDR_LEN;
	if (pos + 2 > mlen)
		return false;
	wlen = rfc_get_be16(buf + pos);
	pos += 2;
	if (pos + wlen + 2 > mlen)
		return false;
	if (wlen > 0) {
		uint8_t plen = buf[pos];
		size_t pbytes = (plen + 7u) / 8u;
		uint8_t tmp[4] = {0, 0, 0, 0};

		if (1 + pbytes > wlen || pbytes > 4)
			return false;
		memcpy(tmp, buf + pos + 1, pbytes);
		out->withdraw = true;
		out->pfx.prefix_len = plen;
		out->pfx.la = rfc_get_be32(tmp);
		return true;
	}

	palen = rfc_get_be16(buf + pos);
	pos += 2;
	pa_end = pos + palen;
	if (pa_end > mlen)
		return false;

	while (pos + 3 <= pa_end) {
		uint8_t flags = buf[pos++];
		uint8_t type = buf[pos++];
		uint16_t alen;

		if (flags & 0x10u) {
			if (pos + 2 > pa_end)
				return false;
			alen = rfc_get_be16(buf + pos);
			pos += 2;
		} else {
			alen = buf[pos++];
		}
		if (pos + alen > pa_end)
			return false;

		if (type == 2 && alen >= 2) {
			out->as_path_len = buf[pos + 1];
		} else if (type == 3 && alen == 4) {
			out->next_hop_v4 = rfc_get_be32(buf + pos);
		} else if (type == 32 && alen >= 12) {
			out->asn = rfc_get_be32(buf + pos);
			if (rfc_get_be32(buf + pos + 4) == 8u)
				out->pfx.rn = rfc_get_be32(buf + pos + 8);
		} else if (type == 250 && alen == 4) {
			out->cost_factor = rfc_get_be32(buf + pos);
		}
		pos += alen;
	}

	if (pos < mlen) {
		uint8_t plen = buf[pos++];
		size_t pbytes = (plen + 7u) / 8u;
		uint8_t tmp[4] = {0, 0, 0, 0};

		if (pos + pbytes > mlen || pbytes > 4)
			return false;
		memcpy(tmp, buf + pos, pbytes);
		out->pfx.prefix_len = plen;
		out->pfx.la = rfc_get_be32(tmp);
		out->active = true;
		return out->next_hop_v4 != 0;
	}
	return false;
}
