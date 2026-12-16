/* SPDX-License-Identifier: GPL-2.0 */
/* Userspace core helpers for IPv8 (draft-thain-ipv8-04). */
#ifndef IPV8_CORE_H
#define IPV8_CORE_H

#include "uapi/linux/ipv8.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define IPV8_ADDR_STR_MAX	64
#define IPV8_MAX_OCTETS		4

/* Result of parsing a canonical locator or prefix. */
struct ipv8_parsed {
	uint32_t	rn;		/* host order */
	uint32_t	rn_mask;	/* host order, 0xffffffff = exact */
	uint32_t	la;		/* host order, network byte order LA */
	uint32_t	prefix_len;	/* 0..32, applies to LA only */
	bool		has_prefix;
};

/*
 * Render an address as "<RN>-<LA>" (no prefix).
 * RN is rendered as a decimal integer when its leading octet is 0, otherwise
 * as four dotted octets. LA is always dotted-quad.
 * Returns the number of bytes written (excluding NUL), or 0 on error.
 */
size_t ipv8_addr_format(char *buf, size_t buflen, uint32_t rn, uint32_t la);

/* Render "<RN>-<LA>/<len>"; len must be 0..32. Returns bytes written or 0. */
size_t ipv8_prefix_format(char *buf, size_t buflen, uint32_t rn, uint32_t la,
			  uint32_t len);

/*
 * Render "<RN_OR_WILDCARD>-<LA>/<len>" using @rn_mask (0xff=exact, 0x00=*).
 */
size_t ipv8_route_prefix_format(char *buf, size_t buflen, uint32_t rn,
				uint32_t rn_mask, uint32_t la, uint32_t len);

/* Parse "<RN>-<LA>" into rn/la. Returns true on success. */
bool ipv8_addr_parse(const char *str, uint32_t *rn, uint32_t *la);

/* Parse "<RN>-<LA>/<len>" into parsed. Returns true on success. */
bool ipv8_prefix_parse(const char *str, struct ipv8_parsed *out);

/*
 * Parse a route locator "<RN_OR_WILDCARD>-<LA>[/<len>]" where dotted octets
 * in 127.x, 200.x, or 222.x RNs may use '*' as a per-octet wildcard.
 */
bool ipv8_route_prefix_parse(const char *str, struct ipv8_parsed *out);

/* RFC 1071 16-bit one's complement checksum over an IPv4 header. */
uint16_t ipv8_ip4_checksum(const void *ip4_hdr, size_t ihl_bytes);

/*
 * Validate an IPv8 packet (12-byte shim followed by IPv4 header):
 * shim version == 8, inner IPv4 version == 4, ihl >= 5, tot_len consistent,
 * and inner IPv4 header checksum valid.
 */
bool ipv8_pkt_validate(const void *pkt, size_t pkt_len);

/* True when Destination Route Number is zero (IPv4-Compatible Form). */
bool ipv8_is_ipv4_compatible(const struct ipv8_shim *shim);

/* Reserved-RN helpers (host order). */
bool ipv8_rn_is_reserved(uint32_t rn);
const char *ipv8_rn_reserved_name(uint32_t rn);

/* Dotted-quad helpers. */
bool ipv8_la_format(char *buf, size_t buflen, uint32_t la);
bool ipv8_la_parse(const char *str, uint32_t *la);

#endif /* IPV8_CORE_H */
