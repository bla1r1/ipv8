/* SPDX-License-Identifier: GPL-2.0 */
/* XLATE8 translation & border policy core (draft-thain-ipv8-04 §7.4, §8.2). */
#ifndef IPV8_XLATE8_CORE_H
#define IPV8_XLATE8_CORE_H

#include "ipv8_core.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define XLATE8_HANDLE_BASE	0xC6120000u	/* 198.18.0.0 */
#define XLATE8_HANDLE_MASK	0xFFFE0000u	/* /15 */
#define XLATE8_MAX_FLOWS	512

struct xlate8_flow {
	bool		active;
	uint32_t	client_ip;	/* host order */
	uint32_t	handle_ip;	/* host order (198.18.0.0/15) */
	uint32_t	target_rn;	/* host order */
	uint32_t	target_la;	/* host order */
};

struct xlate8_table {
	struct xlate8_flow	flows[XLATE8_MAX_FLOWS];
	uint32_t		public_nat_ip;	/* optional 8-to-4 SNAT IP */
};

void xlate8_table_init(struct xlate8_table *tbl, uint32_t public_nat_ip);

bool xlate8_bind_4to8(struct xlate8_table *tbl, uint32_t client_ip,
		      uint32_t handle_ip, uint32_t target_rn,
		      uint32_t target_la);

/*
 * Translate an IPv4-only client packet (src_ip -> dst_ip) into IPv8
 * (out_dst_rn, out_dst_la). Returns true if a 4-to-8 handle binding matched,
 * false if dst_ip is treated as direct (RN 0 or own RN).
 */
bool xlate8_translate_4to8(const struct xlate8_table *tbl, uint32_t src_ip,
			   uint32_t dst_ip, uint32_t own_rn,
			   uint32_t *out_dst_rn, uint32_t *out_dst_la);

/*
 * Check 8-to-4 egress policy toward an outside (IPv4 Internet) interface.
 * Returns true if packet is allowed (with out_dst_ip set), false if dropped
 * (e.g. private 127.x or scoped 222.x RN crossing an outside boundary).
 */
bool xlate8_egress_8to4(const struct xlate8_table *tbl, bool outside_if,
			uint32_t dst_rn, uint32_t dst_la, uint32_t *out_dst_ip,
			uint32_t *out_src_ip);

/*
 * Reverse lookup for return 8-to-4 traffic: given (client_ip, src_rn, src_la),
 * find the active handle_ip (198.18.0.0/15) so the IPv4-only client sees the
 * reply coming from the handle it queried in DNS8. Returns 0 if not found.
 */
uint32_t xlate8_reverse_handle(const struct xlate8_table *tbl,
			       uint32_t client_ip, uint32_t src_rn,
			       uint32_t src_la);

/*
 * Rewrite a bare IPv4 packet into an IPv8 packet (12-byte shim + IPv4),
 * applying 4-to-8 handle translation and recomputing IPv4 + L4 (IPv8
 * 20-byte pseudo-header) checksums. Returns 0 on success, -1 on error.
 */
int xlate8_rewrite_4to8(const struct xlate8_table *tbl, uint32_t own_rn,
			const uint8_t *ip4_pkt, size_t ip4_len,
			uint8_t *out_v8, size_t out_cap, size_t *out_len);

/*
 * Rewrite an IPv8 packet (12-byte shim + IPv4) into a bare IPv4 packet,
 * applying outside border checks, reverse handle mapping (or RN 0 SNAT),
 * and recomputing IPv4 + L4 (IPv4 12-byte pseudo-header) checksums.
 * Returns 0 on success, -1 on drop/error.
 */
int xlate8_rewrite_8to4(const struct xlate8_table *tbl, bool outside_if,
			const uint8_t *v8_pkt, size_t v8_len,
			uint8_t *out_ip4, size_t out_cap, size_t *out_len);

#endif /* IPV8_XLATE8_CORE_H */
