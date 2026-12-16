// SPDX-License-Identifier: GPL-2.0
/* DNS8 Handle Resolver core logic (draft-thain-ipv8-04 section 8.2). */
#include "dns8_core.h"

#include <ctype.h>
#include <string.h>

static bool dns8_name_eq(const char *a, const char *b)
{
	while (*a && *b) {
		if (tolower((unsigned char)*a) != tolower((unsigned char)*b))
			return false;
		a++;
		b++;
	}
	return *a == '\0' && *b == '\0';
}

static bool dns8_is_scoped_rn(uint32_t rn)
{
	return (rn >> 24) == IPV8_RN_SCOPED;
}

static bool dns8_scoped_allowed(const struct dns8_table *tbl, uint32_t rn)
{
	size_t i;

	for (i = 0; i < tbl->num_scoped_rns; i++) {
		if (tbl->scoped_rns[i] == rn)
			return true;
	}
	return false;
}

void dns8_table_init(struct dns8_table *tbl, uint32_t client_rn)
{
	memset(tbl, 0, sizeof(*tbl));
	tbl->client_rn = client_rn;
	tbl->next_offset = 1u; /* skip .0.0 */
}

bool dns8_table_add_record(struct dns8_table *tbl, const char *name,
			   uint32_t rn, uint32_t la)
{
	size_t len;
	struct dns8_record *rec;

	if (!name || !*name)
		return false;
	len = strlen(name);
	if (len >= DNS8_NAME_MAX)
		return false;
	if (len > 1 && name[len - 1] == '.')
		len--;

	if (tbl->num_records >= DNS8_MAX_RECORDS)
		return false;
	rec = &tbl->records[tbl->num_records++];
	memcpy(rec->name, name, len);
	rec->name[len] = '\0';
	rec->rn = rn;
	rec->la = la;
	return true;
}

bool dns8_table_allow_scoped(struct dns8_table *tbl, uint32_t scoped_rn)
{
	if (tbl->num_scoped_rns >= DNS8_MAX_SCOPED_ALLOW)
		return false;
	if (dns8_scoped_allowed(tbl, scoped_rn))
		return true;
	tbl->scoped_rns[tbl->num_scoped_rns++] = scoped_rn;
	return true;
}

static bool dns8_handle_in_use(const struct dns8_table *tbl, uint32_t client_ip,
			       uint32_t handle_ip)
{
	size_t i;

	for (i = 0; i < DNS8_MAX_BINDINGS; i++) {
		if (tbl->bindings[i].in_use &&
		    tbl->bindings[i].client_ip == client_ip &&
		    tbl->bindings[i].handle_ip == handle_ip)
			return true;
	}
	return false;
}

static uint32_t dns8_alloc_handle(struct dns8_table *tbl, uint32_t client_ip)
{
	uint32_t tries;

	for (tries = 0; tries < DNS8_HANDLE_COUNT; tries++) {
		uint32_t off = tbl->next_offset;
		uint32_t cand = DNS8_HANDLE_BASE + off;

		tbl->next_offset++;
		if (tbl->next_offset >= DNS8_HANDLE_COUNT - 1u)
			tbl->next_offset = 1u;

		if (!dns8_handle_in_use(tbl, client_ip, cand))
			return cand;
	}
	return 0;
}

struct dns8_result dns8_resolve(struct dns8_table *tbl, uint32_t client_ip,
				const char *qname, uint64_t now_sec)
{
	struct dns8_result res;
	const struct dns8_record *rec = NULL;
	char norm[DNS8_NAME_MAX];
	size_t len, i;
	int free_slot = -1;
	uint32_t handle;

	memset(&res, 0, sizeof(res));
	if (!qname || !*qname) {
		res.status = DNS8_RES_NXDOMAIN;
		return res;
	}

	len = strlen(qname);
	if (len >= sizeof(norm)) {
		res.status = DNS8_RES_NXDOMAIN;
		return res;
	}
	if (len > 1 && qname[len - 1] == '.')
		len--;
	memcpy(norm, qname, len);
	norm[len] = '\0';

	for (i = 0; i < tbl->num_records; i++) {
		if (dns8_name_eq(tbl->records[i].name, norm)) {
			rec = &tbl->records[i];
			break;
		}
	}
	if (!rec) {
		res.status = DNS8_RES_NXDOMAIN;
		return res;
	}

	res.target_rn = rec->rn;
	res.target_la = rec->la;

	/* Section 8.2: Own RN or RN 0 -> real LA, no handle state. */
	if (rec->rn == tbl->client_rn || rec->rn == 0u) {
		res.status = DNS8_RES_OK_DIRECT;
		res.answer_ip = rec->la;
		return res;
	}

	/* Section 8.2: Scoped RN without agreed session -> refuse, no handle. */
	if (dns8_is_scoped_rn(rec->rn) && !dns8_scoped_allowed(tbl, rec->rn)) {
		res.status = DNS8_RES_REFUSED;
		return res;
	}

	/* Sticky handle lookup for (client_ip, target_rn, target_la). */
	for (i = 0; i < DNS8_MAX_BINDINGS; i++) {
		struct dns8_binding *b = &tbl->bindings[i];

		if (!b->in_use) {
			if (free_slot < 0)
				free_slot = (int)i;
			continue;
		}
		if (b->client_ip == client_ip &&
		    b->target_rn == rec->rn &&
		    b->target_la == rec->la) {
			b->last_used_sec = now_sec;
			res.status = DNS8_RES_OK_HANDLE;
			res.answer_ip = b->handle_ip;
			res.new_binding = false;
			return res;
		}
	}

	if (free_slot < 0) {
		res.status = DNS8_RES_EXHAUSTED;
		return res;
	}

	handle = dns8_alloc_handle(tbl, client_ip);
	if (handle == 0) {
		res.status = DNS8_RES_EXHAUSTED;
		return res;
	}

	tbl->bindings[free_slot].in_use = true;
	tbl->bindings[free_slot].client_ip = client_ip;
	tbl->bindings[free_slot].target_rn = rec->rn;
	tbl->bindings[free_slot].target_la = rec->la;
	tbl->bindings[free_slot].handle_ip = handle;
	tbl->bindings[free_slot].last_used_sec = now_sec;

	res.status = DNS8_RES_OK_HANDLE;
	res.answer_ip = handle;
	res.new_binding = true;
	return res;
}

size_t dns8_expire_bindings(struct dns8_table *tbl, uint64_t now_sec,
			    uint64_t ttl_sec)
{
	size_t i, expired = 0;

	for (i = 0; i < DNS8_MAX_BINDINGS; i++) {
		if (!tbl->bindings[i].in_use)
			continue;
		if (now_sec >= tbl->bindings[i].last_used_sec &&
		    (now_sec - tbl->bindings[i].last_used_sec) > ttl_sec) {
			tbl->bindings[i].in_use = false;
			expired++;
		}
	}
	return expired;
}

const struct dns8_binding *dns8_lookup_handle(const struct dns8_table *tbl,
					      uint32_t client_ip,
					      uint32_t handle_ip)
{
	size_t i;

	for (i = 0; i < DNS8_MAX_BINDINGS; i++) {
		if (tbl->bindings[i].in_use &&
		    tbl->bindings[i].client_ip == client_ip &&
		    tbl->bindings[i].handle_ip == handle_ip)
			return &tbl->bindings[i];
	}
	return NULL;
}

int dns8_parse_query(const uint8_t *pkt, size_t pkt_len, uint16_t *txid,
		     char *qname, size_t qname_cap, uint16_t *qtype,
		     uint16_t *qclass, size_t *q_end_off)
{
	size_t off = 12;
	size_t out = 0;
	uint16_t qdcount;

	if (!pkt || pkt_len < 17 || !txid || !qname || qname_cap < 2 ||
	    !qtype || !qclass || !q_end_off)
		return -1;

	*txid = (uint16_t)(((uint16_t)pkt[0] << 8) | pkt[1]);
	qdcount = (uint16_t)(((uint16_t)pkt[4] << 8) | pkt[5]);
	if ((pkt[2] & 0x80u) != 0 || qdcount != 1u)
		return -1;

	while (off < pkt_len) {
		uint8_t lab = pkt[off++];

		if (lab == 0)
			break;
		if ((lab & 0xC0u) != 0 || off + lab > pkt_len)
			return -1;
		if (out > 0) {
			if (out + 1 >= qname_cap)
				return -1;
			qname[out++] = '.';
		}
		if (out + lab >= qname_cap)
			return -1;
		memcpy(qname + out, pkt + off, lab);
		out += lab;
		off += lab;
	}
	qname[out] = '\0';

	if (off + 4 > pkt_len)
		return -1;

	*qtype = (uint16_t)(((uint16_t)pkt[off] << 8) | pkt[off + 1]);
	*qclass = (uint16_t)(((uint16_t)pkt[off + 2] << 8) | pkt[off + 3]);
	*q_end_off = off + 4;
	return 0;
}

size_t dns8_build_reply(uint8_t *out, size_t out_cap, const uint8_t *req,
			size_t req_len, size_t q_end_off, uint8_t rcode,
			uint32_t answer_ip, uint32_t ttl)
{
	size_t pos;

	(void)req_len;
	if (!out || !req || q_end_off < 17 || q_end_off > out_cap)
		return 0;

	memcpy(out, req, q_end_off);
	/* QR=1, AA=1, preserve RD, RA=1, RCODE */
	out[2] = (uint8_t)(0x84u | (req[2] & 0x01u));
	out[3] = (uint8_t)(0x80u | (rcode & 0x0Fu));
	/* ANCOUNT = 1 if rcode == 0 and answer_ip != 0 */
	out[6] = 0;
	out[7] = (rcode == 0 && answer_ip != 0) ? 1u : 0u;
	out[8] = 0;
	out[9] = 0;
	out[10] = 0;
	out[11] = 0;

	pos = q_end_off;
	if (rcode == 0 && answer_ip != 0) {
		if (pos + 16 > out_cap)
			return 0;
		/* Name pointer to offset 12 (0xC00C) */
		out[pos++] = 0xC0u;
		out[pos++] = 0x0Cu;
		/* TYPE A (1), CLASS IN (1) */
		out[pos++] = 0x00u;
		out[pos++] = 0x01u;
		out[pos++] = 0x00u;
		out[pos++] = 0x01u;
		/* TTL */
		out[pos++] = (uint8_t)((ttl >> 24) & 0xFFu);
		out[pos++] = (uint8_t)((ttl >> 16) & 0xFFu);
		out[pos++] = (uint8_t)((ttl >> 8) & 0xFFu);
		out[pos++] = (uint8_t)(ttl & 0xFFu);
		/* RDLENGTH = 4 */
		out[pos++] = 0x00u;
		out[pos++] = 0x04u;
		/* RDATA (IPv4) */
		out[pos++] = (uint8_t)((answer_ip >> 24) & 0xFFu);
		out[pos++] = (uint8_t)((answer_ip >> 16) & 0xFFu);
		out[pos++] = (uint8_t)((answer_ip >> 8) & 0xFFu);
		out[pos++] = (uint8_t)(answer_ip & 0xFFu);
	}
	return pos;
}
