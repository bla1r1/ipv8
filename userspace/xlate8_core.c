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
