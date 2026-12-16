// SPDX-License-Identifier: GPL-2.0
/* Userspace core helpers for IPv8 (draft-thain-ipv8-04). */
#include "ipv8_core.h"

#include <errno.h>
#include <stdio.h>
#include <string.h>

#define RN_DEC_MAX	0x00ffffffu

static bool num(const char *s, const char *end, uint32_t max, uint32_t *out)
{
	uint64_t v = 0;
	const char *p = s;

	if (end == s || *s < '0' || *s > '9')
		return false;
	if (end - s > 1 && s[0] == '0')
		return false;
	for (; p < end; p++)
		v = v * 10 + (uint32_t)(*p - '0');
	if (v > max)
		return false;
	*out = (uint32_t)v;
	return true;
}

bool ipv8_la_format(char *buf, size_t buflen, uint32_t la)
{
	uint32_t b;

	if (!buf || buflen < 16)
		return false;
	b = la;
	if (snprintf(buf, buflen, "%u.%u.%u.%u", (b >> 24) & 0xff,
		     (b >> 16) & 0xff, (b >> 8) & 0xff, b & 0xff) < 0)
		return false;
	return true;
}

bool ipv8_la_parse(const char *str, uint32_t *la)
{
	uint32_t oct[4] = { 0, 0, 0, 0 };
	const char *p = str;
	int i;

	if (!str || !la)
		return false;
	for (i = 0; i < 4; i++) {
		const char *e = p;

		while (*e >= '0' && *e <= '9')
			e++;
		if (!num(p, e, 255, &oct[i]))
			return false;
		p = e;
		if (i < 3) {
			if (*p != '.')
				return false;
			p++;
		}
	}
	if (*p != '\0' && *p != '/')
		return false;
	*la = (oct[0] << 24) | (oct[1] << 16) | (oct[2] << 8) | oct[3];
	return true;
}

size_t ipv8_addr_format(char *buf, size_t buflen, uint32_t rn, uint32_t la)
{
	char lastr[16];
	int n;

	if (!buf || buflen == 0)
		return 0;
	if (!ipv8_la_format(lastr, sizeof(lastr), la))
		return 0;
	if ((rn >> 24) == 0)
		n = snprintf(buf, buflen, "%u-%s", rn, lastr);
	else
		n = snprintf(buf, buflen, "%u.%u.%u.%u-%s", (rn >> 24) & 0xff,
			     (rn >> 16) & 0xff, (rn >> 8) & 0xff, rn & 0xff,
			     lastr);
	if (n < 0 || (size_t)n >= buflen)
		return 0;
	return (size_t)n;
}

size_t ipv8_prefix_format(char *buf, size_t buflen, uint32_t rn, uint32_t la,
			  uint32_t len)
{
	char base[IPV8_ADDR_STR_MAX];
	size_t n;
	int w;

	if (len > 32)
		return 0;
	n = ipv8_addr_format(base, sizeof(base), rn, la);
	if (n == 0)
		return 0;
	w = snprintf(buf, buflen, "%s/%u", base, len);
	if (w < 0 || (size_t)w >= buflen)
		return 0;
	return (size_t)w;
}

size_t ipv8_route_prefix_format(char *buf, size_t buflen, uint32_t rn,
				uint32_t rn_mask, uint32_t la, uint32_t len)
{
	char lastr[16];
	char rnstr[32];
	int off = 0;
	int i, w;

	if (len > 32 || !buf || buflen == 0)
		return 0;
	if (rn_mask == 0xffffffffu || rn_mask == 0)
		return ipv8_prefix_format(buf, buflen, rn, la, len);
	if (!ipv8_la_format(lastr, sizeof(lastr), la))
		return 0;

	for (i = 0; i < 4; i++) {
		int shift = (3 - i) * 8;
		uint32_t m = (rn_mask >> shift) & 0xffu;
		uint32_t o = (rn >> shift) & 0xffu;

		if (i > 0)
			rnstr[off++] = '.';
		if (m == 0)
			w = snprintf(rnstr + off, sizeof(rnstr) - (size_t)off, "*");
		else
			w = snprintf(rnstr + off, sizeof(rnstr) - (size_t)off,
				     "%u", o);
		if (w < 0 || (size_t)(off + w) >= sizeof(rnstr))
			return 0;
		off += w;
	}

	w = snprintf(buf, buflen, "%s-%s/%u", rnstr, lastr, len);
	if (w < 0 || (size_t)w >= buflen)
		return 0;
	return (size_t)w;
}

static bool rn_allows_wildcard(uint32_t lead_oct)
{
	return lead_oct == IPV8_RN_PRIVATE_INTERNAL ||
	       lead_oct == IPV8_RN_SCOPED ||
	       lead_oct == IPV8_RN_RINE_PEERING;
}

static bool parse_rn(const char *s, const char **end, uint32_t *rn,
		     uint32_t *rn_mask, bool allow_wildcard)
{
	const char *p = s;
	uint32_t oct[4] = { 0, 0, 0, 0 };
	uint32_t mask[4] = { 0xffu, 0xffu, 0xffu, 0xffu };
	int i, dots = 0;

	for (; *p && *p != '-' && *p != '/'; p++)
		if (*p == '.')
			dots++;
	if (dots == 0) {
		const char *e = s;

		while (*e >= '0' && *e <= '9')
			e++;
		if (!num(s, e, RN_DEC_MAX, rn))
			return false;
		*rn_mask = 0xffffffffu;
		*end = e;
		return true;
	}
	if (dots != 3)
		return false;
	p = s;
	for (i = 0; i < 4; i++) {
		const char *e = p;

		if (allow_wildcard && *p == '*' &&
		    (p[1] == '.' || p[1] == '-' || p[1] == '\0')) {
			if (i == 0)
				return false;
			oct[i] = 0;
			mask[i] = 0;
			p++;
		} else {
			while (*e >= '0' && *e <= '9')
				e++;
			if (!num(p, e, 255, &oct[i]))
				return false;
			p = e;
		}
		if (i < 3) {
			if (*p != '.')
				return false;
			p++;
		}
	}
	if (oct[0] == 0)
		return false;
	*rn_mask = (mask[0] << 24) | (mask[1] << 16) | (mask[2] << 8) | mask[3];
	if (*rn_mask != 0xffffffffu && !rn_allows_wildcard(oct[0]))
		return false;
	*rn = (oct[0] << 24) | (oct[1] << 16) | (oct[2] << 8) | oct[3];
	*end = p;
	return true;
}

static bool parse_legacy_8oct(const char *str, struct ipv8_parsed *out)
{
	uint32_t oct[8] = { 0 };
	const char *p = str;
	int i;

	for (i = 0; i < 8; i++) {
		const char *e = p;

		while (*e >= '0' && *e <= '9')
			e++;
		if (!num(p, e, 255, &oct[i]))
			return false;
		p = e;
		if (i < 7) {
			if (*p != '.')
				return false;
			p++;
		}
	}
	out->rn = (oct[0] << 24) | (oct[1] << 16) | (oct[2] << 8) | oct[3];
	out->rn_mask = 0xffffffffu;
	out->la = (oct[4] << 24) | (oct[5] << 16) | (oct[6] << 8) | oct[7];
	out->has_prefix = false;
	out->prefix_len = 0;
	if (*p == '/') {
		const char *s = ++p, *e2 = s;
		uint32_t len = 0;

		while (*e2 >= '0' && *e2 <= '9')
			e2++;
		if (!num(s, e2, 32, &len) || *e2 != '\0')
			return false;
		out->prefix_len = len;
		out->has_prefix = true;
	} else if (*p != '\0') {
		return false;
	}
	return true;
}

static bool parse_prefix_impl(const char *str, struct ipv8_parsed *out,
			      bool allow_wildcard)
{
	const char *p, *e = NULL;
	uint32_t rn = 0, rn_mask = 0xffffffffu, la = 0;

	if (!str || !out)
		return false;
	if (!strchr(str, '-') && parse_legacy_8oct(str, out))
		return true;
	p = str;
	if (!parse_rn(p, &e, &rn, &rn_mask, allow_wildcard))
		return false;
	p = e;
	if (*p != '-')
		return false;
	p++;
	if (!ipv8_la_parse(p, &la))
		return false;
	while (*p && *p != '/')
		p++;
	out->rn = rn;
	out->rn_mask = rn_mask;
	out->la = la;
	out->has_prefix = false;
	out->prefix_len = 0;
	if (*p == '/') {
		const char *s = ++p, *e2 = s;
		uint32_t len = 0;

		while (*e2 >= '0' && *e2 <= '9')
			e2++;
		if (!num(s, e2, 32, &len) || *e2 != '\0')
			return false;
		out->prefix_len = len;
		out->has_prefix = true;
	} else if (*p != '\0') {
		return false;
	}
	return true;
}

bool ipv8_prefix_parse(const char *str, struct ipv8_parsed *out)
{
	return parse_prefix_impl(str, out, false);
}

bool ipv8_route_prefix_parse(const char *str, struct ipv8_parsed *out)
{
	return parse_prefix_impl(str, out, true);
}

bool ipv8_addr_parse(const char *str, uint32_t *rn, uint32_t *la)
{
	struct ipv8_parsed out;

	if (!ipv8_prefix_parse(str, &out) || out.has_prefix)
		return false;
	if (rn)
		*rn = out.rn;
	if (la)
		*la = out.la;
	return true;
}
uint16_t ipv8_ip4_checksum(const void *ip4_hdr, size_t ihl_bytes)
{
	const uint8_t *p = (const uint8_t *)ip4_hdr;
	uint32_t sum = 0;
	size_t i;

	if (!ip4_hdr || ihl_bytes < IPV8_MIN_IP4_LEN || (ihl_bytes % 4) != 0)
		return 0;
	for (i = 0; i + 1 < ihl_bytes; i += 2) {
		uint16_t w = (uint16_t)((p[i] << 8) | p[i + 1]);

		if (i == 10) /* IPv4 checksum field */
			w = 0;
		sum += w;
	}
	while (sum >> 16)
		sum = (sum & 0xffffu) + (sum >> 16);
	return (uint16_t)(~sum & 0xffffu);
}

bool ipv8_pkt_validate(const void *pkt, size_t pkt_len)
{
	const struct ipv8_shim *shim;
	const uint8_t *ip4;
	uint32_t ihl_bytes, tot_len;
	uint16_t csum;

	if (!pkt || pkt_len < IPV8_MIN_HDR_LEN)
		return false;
	shim = (const struct ipv8_shim *)pkt;
	if (ipv8_shim_ver(shim) != IPV8_VERSION)
		return false;
	ip4 = (const uint8_t *)pkt + IPV8_SHIM_LEN;
	if ((ip4[0] >> 4) != 4)
		return false;
	ihl_bytes = (uint32_t)(ip4[0] & 0x0f) * 4u;
	if (ihl_bytes < IPV8_MIN_IP4_LEN || IPV8_SHIM_LEN + ihl_bytes > pkt_len)
		return false;
	tot_len = ((uint32_t)ip4[2] << 8) | ip4[3];
	if (tot_len < ihl_bytes || IPV8_SHIM_LEN + tot_len > pkt_len)
		return false;
	csum = (uint16_t)(((uint16_t)ip4[10] << 8) | ip4[11]);
	if (csum != 0 && csum != ipv8_ip4_checksum(ip4, ihl_bytes))
		return false;
	return true;
}

bool ipv8_is_ipv4_compatible(const struct ipv8_shim *shim)
{
	if (!shim)
		return false;
	return shim->daddr_rn == 0;
}

bool ipv8_rn_is_reserved(uint32_t rn)
{
	uint8_t oct = (uint8_t)(rn >> 24);

	return oct == IPV8_RN_PRIVATE_INTERNAL ||
	       oct == IPV8_RN_RINE_PEERING ||
	       oct == IPV8_RN_ROUTE_CONNECT ||
	       oct == IPV8_RN_SCOPED ||
	       oct == IPV8_RN_EXPERIMENTAL ||
	       oct == IPV8_RN_SYSTEM_MASK ||
	       oct == IPV8_RN_SYSTEM;
}

const char *ipv8_rn_reserved_name(uint32_t rn)
{
	uint8_t oct = (uint8_t)(rn >> 24);

	switch (oct) {
	case IPV8_RN_PRIVATE_INTERNAL:
		return "private";
	case IPV8_RN_RINE_PEERING:
		return "rine-peering";
	case IPV8_RN_ROUTE_CONNECT:
		return "route-connect";
	case IPV8_RN_SCOPED:
		return "scoped";
	case IPV8_RN_EXPERIMENTAL:
		return "experimental";
	case IPV8_RN_SYSTEM_MASK:
		return "system-mask";
	case IPV8_RN_SYSTEM:
		return "system";
	default:
		return NULL;
	}
}
