/* SPDX-License-Identifier: GPL-2.0 */
/* DHCP8 Lease & Route Number Assignment core (draft-thain-ipv8-04). */
#ifndef IPV8_DHCP8_CORE_H
#define IPV8_DHCP8_CORE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define DHCP8_MAGIC_COOKIE	0x63825363u
#define DHCP8_DISCOVER		1u
#define DHCP8_OFFER		2u
#define DHCP8_REQUEST		3u
#define DHCP8_ACK		5u
#define DHCP8_NAK		6u

/* Private-use DHCP option carrying the 32-bit IPv8 Route Number */
#define DHCP8_OPT_RN		224u
#define DHCP8_MAX_LEASES	128

struct dhcp8_lease {
	bool		in_use;
	uint8_t		mac[6];
	uint32_t	la;		/* host order */
	uint32_t	rn;		/* host order */
	uint64_t	expires_sec;
};

struct dhcp8_pool {
	uint32_t		rn;		/* Zone RN (host order) */
	uint32_t		la_start;	/* host order */
	uint32_t		la_end;		/* host order */
	uint32_t		gw_la;		/* host order */
	uint32_t		dns8_ip;	/* host order */
	uint32_t		lease_sec;
	struct dhcp8_lease	leases[DHCP8_MAX_LEASES];
};

void dhcp8_pool_init(struct dhcp8_pool *pool, uint32_t rn, uint32_t la_start,
		     uint32_t la_end, uint32_t gw_la, uint32_t dns8_ip,
		     uint32_t lease_sec);

/* Allocate or renew a sticky <RN>-<LA> lease for @mac. */
const struct dhcp8_lease *dhcp8_assign(struct dhcp8_pool *pool,
				       const uint8_t mac[6], uint64_t now_sec);

/* Process a DHCPv4/DHCP8 packet and build OFFER/ACK reply. Returns reply len or 0. */
size_t dhcp8_handle_packet(struct dhcp8_pool *pool, const uint8_t *req,
			   size_t req_len, uint8_t *rsp, size_t rsp_cap,
			   uint64_t now_sec);

#endif /* IPV8_DHCP8_CORE_H */
