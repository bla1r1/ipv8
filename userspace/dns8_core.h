/* SPDX-License-Identifier: GPL-2.0 */
/* DNS8 Handle Resolver core logic (draft-thain-ipv8-04 section 8.2). */
#ifndef IPV8_DNS8_CORE_H
#define IPV8_DNS8_CORE_H

#include "ipv8_core.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* RFC 2544 benchmark range used for DNS8 handles: 198.18.0.0/15 (131,072 addrs) */
#define DNS8_HANDLE_BASE	0xC6120000u	/* 198.18.0.0 */
#define DNS8_HANDLE_MASK	0xFFFE0000u	/* /15 */
#define DNS8_HANDLE_COUNT	131072u
#define DNS8_HANDLE_TTL		300u

#define DNS8_MAX_RECORDS	256
#define DNS8_MAX_BINDINGS	512
#define DNS8_MAX_SCOPED_ALLOW	64
#define DNS8_NAME_MAX		256

enum dns8_resolve_status {
	DNS8_RES_OK_DIRECT = 0,	/* Own RN or RN 0: real LA returned */
	DNS8_RES_OK_HANDLE,	/* Cross-RN: 198.18.0.0/15 handle minted/reused */
	DNS8_RES_NXDOMAIN,	/* Name not found */
	DNS8_RES_REFUSED,	/* Scoped RN (222.x) without active session */
	DNS8_RES_EXHAUSTED,	/* Handle pool exhausted */
};

struct dns8_record {
	char		name[DNS8_NAME_MAX];
	uint32_t	rn;		/* host order */
	uint32_t	la;		/* host order */
};

struct dns8_binding {
	bool		in_use;
	uint32_t	client_ip;	/* host order */
	uint32_t	target_rn;	/* host order */
	uint32_t	target_la;	/* host order */
	uint32_t	handle_ip;	/* host order (198.18.0.0/15) */
	uint64_t	last_used_sec;
};

struct dns8_table {
	uint32_t		client_rn;	/* Zone's local RN (host order) */
	uint32_t		next_offset;	/* Next candidate in 198.18.0.0/15 */
	struct dns8_record	records[DNS8_MAX_RECORDS];
	size_t			num_records;
	uint32_t		scoped_rns[DNS8_MAX_SCOPED_ALLOW];
	size_t			num_scoped_rns;
	struct dns8_binding	bindings[DNS8_MAX_BINDINGS];
};

struct dns8_result {
	enum dns8_resolve_status status;
	uint32_t		answer_ip;	/* host order */
	uint32_t		target_rn;	/* host order */
	uint32_t		target_la;	/* host order */
	bool			new_binding;
};

void dns8_table_init(struct dns8_table *tbl, uint32_t client_rn);
bool dns8_table_add_record(struct dns8_table *tbl, const char *name,
			   uint32_t rn, uint32_t la);
bool dns8_table_allow_scoped(struct dns8_table *tbl, uint32_t scoped_rn);

/*
 * Resolve @qname for @client_ip at timestamp @now_sec per section 8.2:
 *  - Own RN -> real LA (no handle)
 *  - RN 0   -> real public LA (no handle)
 *  - Scoped RN (222.x) without session -> DNS8_RES_REFUSED
 *  - Other RN -> sticky handle in 198.18.0.0/15 keyed by (client_ip, rn, la)
 */
struct dns8_result dns8_resolve(struct dns8_table *tbl, uint32_t client_ip,
				const char *qname, uint64_t now_sec);

/* Expire handle bindings idle for more than @ttl_sec seconds. */
size_t dns8_expire_bindings(struct dns8_table *tbl, uint64_t now_sec,
			    uint64_t ttl_sec);

/* Look up an active binding by (client_ip, handle_ip). */
const struct dns8_binding *dns8_lookup_handle(const struct dns8_table *tbl,
					      uint32_t client_ip,
					      uint32_t handle_ip);

/*
 * Minimal RFC 1035 wire parser/builder for single-question A queries.
 * Returns 0 on success, -1 on malformed/unsupported packet.
 */
int dns8_parse_query(const uint8_t *pkt, size_t pkt_len, uint16_t *txid,
		     char *qname, size_t qname_cap, uint16_t *qtype,
		     uint16_t *qclass, size_t *q_end_off);

size_t dns8_build_reply(uint8_t *out, size_t out_cap, const uint8_t *req,
			size_t req_len, size_t q_end_off, uint8_t rcode,
			uint32_t answer_ip, uint32_t ttl);

#endif /* IPV8_DNS8_CORE_H */
