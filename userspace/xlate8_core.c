// SPDX-License-Identifier: GPL-2.0
/* XLATE8 translation & border policy core (draft-thain-ipv8-04 §7.4, §8.2). */
#include "xlate8_core.h"

#include <string.h>

void xlate8_table_init(struct xlate8_table *tbl, uint32_t public_nat_ip)
{
	memset(tbl, 0, sizeof(*tbl));
	tbl->public_nat_ip = public_nat_ip;
}

bool xlate8_bind_4to8(struct xlate8_table *tbl, uint32_t client_ip,
		      uint32_t handle_ip, uint32_t target_rn,
		      uint32_t target_la)
{
	size_t i;
	int free_slot = -1;

	if ((handle_ip & XLATE8_HANDLE_MASK) != XLATE8_HANDLE_BASE)
		return false;

	for (i = 0; i < XLATE8_MAX_FLOWS; i++) {
		struct xlate8_flow *f = &tbl->flows[i];

		if (!f->active) {
			if (free_slot < 0)
				free_slot = (int)i;
			continue;
		}
		if (f->client_ip == client_ip && f->handle_ip == handle_ip) {
			f->target_rn = target_rn;
			f->target_la = target_la;
			return true;
		}
	}
	if (free_slot < 0)
		return false;

	tbl->flows[free_slot].active = true;
	tbl->flows[free_slot].client_ip = client_ip;
	tbl->flows[free_slot].handle_ip = handle_ip;
	tbl->flows[free_slot].target_rn = target_rn;
	tbl->flows[free_slot].target_la = target_la;
	return true;
}

bool xlate8_translate_4to8(const struct xlate8_table *tbl, uint32_t src_ip,
			   uint32_t dst_ip, uint32_t own_rn,
			   uint32_t *out_dst_rn, uint32_t *out_dst_la)
{
	size_t i;

	if ((dst_ip & XLATE8_HANDLE_MASK) == XLATE8_HANDLE_BASE) {
		for (i = 0; i < XLATE8_MAX_FLOWS; i++) {
			const struct xlate8_flow *f = &tbl->flows[i];

			if (f->active &&
			    f->client_ip == src_ip &&
			    f->handle_ip == dst_ip) {
				*out_dst_rn = f->target_rn;
				*out_dst_la = f->target_la;
				return true;
			}
		}
	}

	/*
	 * Direct IPv4 destination: RFC1918 stays in client's own RN;
	 * anything else is Route Number 0 (public Internet).
	 */
	if ((dst_ip & 0xFF000000u) == 0x0A000000u ||
	    (dst_ip & 0xFFF00000u) == 0xAC100000u ||
	    (dst_ip & 0xFFFF0000u) == 0xC0A80000u)
		*out_dst_rn = own_rn;
	else
		*out_dst_rn = 0u;
	*out_dst_la = dst_ip;
	return false;
}

bool xlate8_egress_8to4(const struct xlate8_table *tbl, bool outside_if,
			uint32_t dst_rn, uint32_t dst_la, uint32_t *out_dst_ip,
			uint32_t *out_src_ip)
{
	uint8_t oct = (uint8_t)(dst_rn >> 24);

	if (outside_if &&
	    (oct == IPV8_RN_PRIVATE_INTERNAL || oct == IPV8_RN_SCOPED))
		return false;

	if (out_dst_ip)
		*out_dst_ip = dst_la;
	if (out_src_ip && tbl->public_nat_ip != 0 && dst_rn == 0u)
		*out_src_ip = tbl->public_nat_ip;
	return true;
}

uint32_t xlate8_reverse_handle(const struct xlate8_table *tbl,
			       uint32_t client_ip, uint32_t src_rn,
			       uint32_t src_la)
{
	size_t i;

	for (i = 0; i < XLATE8_MAX_FLOWS; i++) {
		const struct xlate8_flow *f = &tbl->flows[i];

		if (f->active && f->client_ip == client_ip &&
		    f->target_rn == src_rn && f->target_la == src_la)
			return f->handle_ip;
	}
	return 0;
}

static uint32_t csum_add(uint32_t sum, const uint8_t *buf, size_t len)
{
	size_t i;

	for (i = 0; i + 1 < len; i += 2)
		sum += ((uint32_t)buf[i] << 8) | buf[i + 1];
	if (i < len)
		sum += (uint32_t)buf[i] << 8;
	return sum;
}

static uint16_t csum_fold(uint32_t sum)
{
	while (sum >> 16)
		sum = (sum & 0xFFFFu) + (sum >> 16);
	return (uint16_t)(~sum & 0xFFFFu);
}

static void put_be32(uint8_t *p, uint32_t host)
{
	p[0] = (uint8_t)((host >> 24) & 0xFFu);
	p[1] = (uint8_t)((host >> 16) & 0xFFu);
	p[2] = (uint8_t)((host >> 8) & 0xFFu);
	p[3] = (uint8_t)(host & 0xFFu);
}

static uint32_t get_be32(const uint8_t *p)
{
	return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
	       ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static void update_ip4_csum(uint8_t *ip4, size_t ihl)
{
	uint16_t c;

	ip4[10] = 0;
	ip4[11] = 0;
	c = csum_fold(csum_add(0, ip4, ihl));
	ip4[10] = (uint8_t)(c >> 8);
	ip4[11] = (uint8_t)(c & 0xFFu);
}

static void update_l4_csum(uint8_t *ip4, size_t ihl, size_t ip4_tot,
			   bool use_v8_pseudo, uint32_t srn, uint32_t drn)
{
	uint8_t proto = ip4[9];
	size_t l4_len = ip4_tot - ihl;
	uint8_t *l4 = ip4 + ihl;
	size_t csum_off;
	uint32_t sum = 0;
	uint8_t pseudo[20];
	uint16_t c;

	if (proto == 17u && l4_len >= 8u)
		csum_off = 6u;
	else if (proto == 6u && l4_len >= 20u)
		csum_off = 16u;
	else
		return;

	l4[csum_off] = 0;
	l4[csum_off + 1] = 0;

	if (use_v8_pseudo) {
		put_be32(pseudo + 0, srn);
		memcpy(pseudo + 4, ip4 + 12, 4);
		put_be32(pseudo + 8, drn);
		memcpy(pseudo + 12, ip4 + 16, 4);
		pseudo[16] = 0;
		pseudo[17] = proto;
		pseudo[18] = (uint8_t)((l4_len >> 8) & 0xFFu);
		pseudo[19] = (uint8_t)(l4_len & 0xFFu);
		sum = csum_add(sum, pseudo, 20);
	} else {
		memcpy(pseudo + 0, ip4 + 12, 4);
		memcpy(pseudo + 4, ip4 + 16, 4);
		pseudo[8] = 0;
		pseudo[9] = proto;
		pseudo[10] = (uint8_t)((l4_len >> 8) & 0xFFu);
		pseudo[11] = (uint8_t)(l4_len & 0xFFu);
		sum = csum_add(sum, pseudo, 12);
	}

	sum = csum_add(sum, l4, l4_len);
	c = csum_fold(sum);
	if (proto == 17u && c == 0)
		c = 0xFFFFu;
	l4[csum_off] = (uint8_t)(c >> 8);
	l4[csum_off + 1] = (uint8_t)(c & 0xFFu);
}

int xlate8_rewrite_4to8(const struct xlate8_table *tbl, uint32_t own_rn,
			const uint8_t *ip4_pkt, size_t ip4_len,
			uint8_t *out_v8, size_t out_cap, size_t *out_len)
{
	size_t ihl, tot;
	uint32_t src_ip, dst_ip, dst_rn = 0, dst_la = 0;
	uint8_t *ip4;

	if (!tbl || !ip4_pkt || !out_v8 || !out_len || ip4_len < 20u)
		return -1;
	if ((ip4_pkt[0] >> 4) != 4u)
		return -1;
	ihl = (size_t)(ip4_pkt[0] & 0x0Fu) * 4u;
	tot = ((size_t)ip4_pkt[2] << 8) | ip4_pkt[3];
	if (ihl < 20u || tot < ihl || tot > ip4_len)
		return -1;
	if (IPV8_SHIM_LEN + tot > out_cap)
		return -1;

	src_ip = get_be32(ip4_pkt + 12);
	dst_ip = get_be32(ip4_pkt + 16);
	(void)xlate8_translate_4to8(tbl, src_ip, dst_ip, own_rn,
				    &dst_rn, &dst_la);

	/* 12-byte IPv8 shim */
	put_be32(out_v8 + 0, (uint32_t)IPV8_VERSION << 28);
	put_be32(out_v8 + 4, own_rn);
	put_be32(out_v8 + 8, dst_rn);

	ip4 = out_v8 + IPV8_SHIM_LEN;
	memcpy(ip4, ip4_pkt, tot);
	put_be32(ip4 + 16, dst_la);
	update_ip4_csum(ip4, ihl);
	update_l4_csum(ip4, ihl, tot, true, own_rn, dst_rn);

	*out_len = IPV8_SHIM_LEN + tot;
	return 0;
}

int xlate8_rewrite_8to4(const struct xlate8_table *tbl, bool outside_if,
			const uint8_t *v8_pkt, size_t v8_len,
			uint8_t *out_ip4, size_t out_cap, size_t *out_len)
{
	uint32_t ver_cf, srn, drn, src_la, dst_la;
	uint32_t new_src, new_dst = 0, rev_handle;
	const uint8_t *in_ip4;
	size_t ihl, tot;

	if (!tbl || !v8_pkt || !out_ip4 || !out_len ||
	    v8_len < IPV8_MIN_HDR_LEN)
		return -1;
	ver_cf = get_be32(v8_pkt + 0);
	if ((ver_cf >> 28) != IPV8_VERSION)
		return -1;
	srn = get_be32(v8_pkt + 4);
	drn = get_be32(v8_pkt + 8);

	in_ip4 = v8_pkt + IPV8_SHIM_LEN;
	if ((in_ip4[0] >> 4) != 4u)
		return -1;
	ihl = (size_t)(in_ip4[0] & 0x0Fu) * 4u;
	tot = ((size_t)in_ip4[2] << 8) | in_ip4[3];
	if (ihl < 20u || tot < ihl || IPV8_SHIM_LEN + tot > v8_len ||
	    tot > out_cap)
		return -1;

	src_la = get_be32(in_ip4 + 12);
	dst_la = get_be32(in_ip4 + 16);
	new_src = src_la;

	rev_handle = xlate8_reverse_handle(tbl, dst_la, srn, src_la);
	if (rev_handle != 0) {
		new_src = rev_handle;
		new_dst = dst_la;
	} else {
		if (!xlate8_egress_8to4(tbl, outside_if, drn, dst_la,
					&new_dst, &new_src))
			return -1;
	}

	memcpy(out_ip4, in_ip4, tot);
	put_be32(out_ip4 + 12, new_src);
	put_be32(out_ip4 + 16, new_dst);
	update_ip4_csum(out_ip4, ihl);
	update_l4_csum(out_ip4, ihl, tot, false, 0, 0);

	*out_len = tot;
	return 0;
}
