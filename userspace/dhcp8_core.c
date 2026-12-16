// SPDX-License-Identifier: GPL-2.0
/* DHCP8 Lease & Route Number Assignment core (draft-thain-ipv8-04). */
#include "dhcp8_core.h"

#include <string.h>

static void put_be32(uint8_t *p, uint32_t v)
{
	p[0] = (uint8_t)((v >> 24) & 0xFFu);
	p[1] = (uint8_t)((v >> 16) & 0xFFu);
	p[2] = (uint8_t)((v >> 8) & 0xFFu);
	p[3] = (uint8_t)(v & 0xFFu);
}

static uint32_t get_be32(const uint8_t *p)
{
	return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
	       ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

void dhcp8_pool_init(struct dhcp8_pool *pool, uint32_t rn, uint32_t la_start,
		     uint32_t la_end, uint32_t gw_la, uint32_t dns8_ip,
		     uint32_t lease_sec)
{
	memset(pool, 0, sizeof(*pool));
	pool->rn = rn;
	pool->la_start = la_start;
	pool->la_end = la_end;
	pool->gw_la = gw_la;
	pool->dns8_ip = dns8_ip;
	pool->lease_sec = lease_sec ? lease_sec : 3600u;
}

static bool la_in_use(const struct dhcp8_pool *pool, uint32_t la,
		      uint64_t now_sec)
{
	size_t i;

	for (i = 0; i < DHCP8_MAX_LEASES; i++) {
		if (pool->leases[i].in_use &&
		    pool->leases[i].expires_sec > now_sec &&
		    pool->leases[i].la == la)
			return true;
	}
	return false;
}

const struct dhcp8_lease *dhcp8_assign(struct dhcp8_pool *pool,
				       const uint8_t mac[6], uint64_t now_sec)
{
	size_t i;
	int free_slot = -1;
	uint32_t la;

	for (i = 0; i < DHCP8_MAX_LEASES; i++) {
		struct dhcp8_lease *l = &pool->leases[i];

		if (!l->in_use || l->expires_sec <= now_sec) {
			l->in_use = false;
			if (free_slot < 0)
				free_slot = (int)i;
			continue;
		}
		if (memcmp(l->mac, mac, 6) == 0) {
			l->expires_sec = now_sec + pool->lease_sec;
			return l;
		}
	}
	if (free_slot < 0)
		return NULL;

	for (la = pool->la_start; la <= pool->la_end; la++) {
		if (!la_in_use(pool, la, now_sec)) {
			struct dhcp8_lease *l = &pool->leases[free_slot];

			l->in_use = true;
			memcpy(l->mac, mac, 6);
			l->la = la;
			l->rn = pool->rn;
			l->expires_sec = now_sec + pool->lease_sec;
			return l;
		}
	}
	return NULL;
}

static uint8_t parse_msg_type(const uint8_t *opts, size_t len)
{
	size_t pos = 0;

	while (pos < len) {
		uint8_t code = opts[pos++];
		uint8_t olen;

		if (code == 0xFFu)
			break;
		if (code == 0x00u)
			continue;
		if (pos >= len)
			break;
		olen = opts[pos++];
		if (pos + olen > len)
			break;
		if (code == 53u && olen >= 1u)
			return opts[pos];
		pos += olen;
	}
	return 0;
}

size_t dhcp8_handle_packet(struct dhcp8_pool *pool, const uint8_t *req,
			   size_t req_len, uint8_t *rsp, size_t rsp_cap,
			   uint64_t now_sec)
{
	uint8_t msg_type, reply_type;
	const struct dhcp8_lease *lease;
	size_t pos = 240u;

	if (!pool || !req || !rsp || req_len < 241u || rsp_cap < 300u)
		return 0;
	if (req[0] != 1u || get_be32(req + 236) != DHCP8_MAGIC_COOKIE)
		return 0;

	msg_type = parse_msg_type(req + 240, req_len - 240);
	if (msg_type == DHCP8_DISCOVER)
		reply_type = (uint8_t)DHCP8_OFFER;
	else if (msg_type == DHCP8_REQUEST)
		reply_type = (uint8_t)DHCP8_ACK;
	else
		return 0;

	lease = dhcp8_assign(pool, req + 28, now_sec);
	if (!lease)
		return 0;

	memset(rsp, 0, 300u);
	rsp[0] = 2u; /* BOOTREPLY */
	rsp[1] = req[1];
	rsp[2] = req[2];
	rsp[3] = 0;
	memcpy(rsp + 4, req + 4, 4);   /* xid */
	memcpy(rsp + 10, req + 10, 2); /* flags */
	put_be32(rsp + 16, lease->la); /* yiaddr */
	put_be32(rsp + 20, pool->gw_la); /* siaddr */
	memcpy(rsp + 28, req + 28, 16); /* chaddr */
	put_be32(rsp + 236, DHCP8_MAGIC_COOKIE);

	/* Option 53: DHCP Message Type */
	rsp[pos++] = 53u;
	rsp[pos++] = 1u;
	rsp[pos++] = reply_type;
	/* Option 54: Server ID */
	rsp[pos++] = 54u;
	rsp[pos++] = 4u;
	put_be32(rsp + pos, pool->gw_la);
	pos += 4;
	/* Option 51: Lease Time */
	rsp[pos++] = 51u;
	rsp[pos++] = 4u;
	put_be32(rsp + pos, pool->lease_sec);
	pos += 4;
	/* Option 3: Router */
	rsp[pos++] = 3u;
	rsp[pos++] = 4u;
	put_be32(rsp + pos, pool->gw_la);
	pos += 4;
	/* Option 6: DNS8 */
	rsp[pos++] = 6u;
	rsp[pos++] = 4u;
	put_be32(rsp + pos, pool->dns8_ip);
	pos += 4;
	/* Option 224: IPv8 Route Number */
	rsp[pos++] = (uint8_t)DHCP8_OPT_RN;
	rsp[pos++] = 4u;
	put_be32(rsp + pos, lease->rn);
	pos += 4;
	/* End */
	rsp[pos++] = 0xFFu;
	return pos;
}
