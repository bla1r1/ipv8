/* SPDX-License-Identifier: GPL-2.0 */
/* BGP8 Route Control & Interoperation core (draft-thain-ipv8-04 section 8.6). */
#ifndef IPV8_BGP8_CORE_H
#define IPV8_BGP8_CORE_H

#include "ipv8_core.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define BGP8_MAX_ROUTES		256

enum bgp8_encap_mode {
	BGP8_MODE_NATIVE = 0,	/* Native MP-BGP IPv8 AFI */
	BGP8_MODE_VPNV4,	/* Default Zone-Server PE: RD/RT <RN>:65535 */
	BGP8_MODE_LARGE_COMM,	/* Plain BGP4 + asn-ibgp-path large community */
};

struct bgp8_route {
	bool			active;
	bool			withdraw;
	enum bgp8_encap_mode	mode;
	struct ipv8_parsed	pfx;
	uint32_t		next_hop_v4;	/* host order */
	uint32_t		asn;
	uint32_t		as_path_len;
	uint32_t		med;
	uint32_t		cost_factor;	/* BGP8x scalar CF (0 = unset) */
};

struct bgp8_rib {
	struct bgp8_route	routes[BGP8_MAX_ROUTES];
};

void bgp8_rib_init(struct bgp8_rib *rib);

/*
 * Apply an UPDATE or WITHDRAW to the RIB.
 * Returns true if the route was accepted/changed, false on error/full.
 */
bool bgp8_rib_apply(struct bgp8_rib *rib, const struct bgp8_route *msg);

/*
 * Select the best route for an exact prefix match (rn, rn_mask, la, prefix_len).
 * Tie-break: shortest as_path_len -> lowest med -> lowest next_hop_v4.
 */
const struct bgp8_route *bgp8_rib_best(const struct bgp8_rib *rib, uint32_t rn,
				       uint32_t rn_mask, uint32_t la,
				       uint32_t prefix_len);

/* Format VPNv4 RD/RT "<RN>:65535" per section 8.6. */
size_t bgp8_format_vpnv4_rd(char *buf, size_t cap, uint32_t rn);

/* Format asn-ibgp-path BGP large community "<ASN>:8:<RN>" per section 8.6. */
size_t bgp8_format_large_comm(char *buf, size_t cap, uint32_t asn, uint32_t rn);

/* Serialize / parse a BGP8 control message line (terminated by '\n'). */
size_t bgp8_msg_format(char *buf, size_t cap, const struct bgp8_route *msg);
bool bgp8_msg_parse(const char *line, struct bgp8_route *out);

/* RFC 4271 / RFC 4760 / RFC 8092 binary BGP8 wire framing. */
#define BGP8_RFC_HDR_LEN	19u
#define BGP8_RFC_OPEN		1u
#define BGP8_RFC_UPDATE		2u
#define BGP8_RFC_KEEPALIVE	4u

size_t bgp8_rfc_encode_open(uint8_t *buf, size_t cap, uint16_t asn,
			    uint32_t bgp_id, bool cap_mp_ipv8,
			    bool cap_bgp8x);
bool bgp8_rfc_decode_open(const uint8_t *buf, size_t len, uint16_t *asn,
			  uint32_t *bgp_id, bool *cap_mp_ipv8,
			  bool *cap_bgp8x);

size_t bgp8_rfc_encode_keepalive(uint8_t *buf, size_t cap);

size_t bgp8_rfc_encode_update(uint8_t *buf, size_t cap,
			      const struct bgp8_route *msg);
bool bgp8_rfc_decode_update(const uint8_t *buf, size_t len,
			    struct bgp8_route *out);

#endif /* IPV8_BGP8_CORE_H */
