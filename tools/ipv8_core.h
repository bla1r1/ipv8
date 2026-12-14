/* SPDX-License-Identifier: GPL-2.0 */
/* Userspace core helpers for IPv8 (draft-thain-ipv8-03). */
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

/* Parse "<RN>-<LA>" into rn/la. Returns true on success. */
bool ipv8_addr_parse(const char *str, uint32_t *rn, uint32_t *la);

/* Parse "<RN>-<LA>/<len>" into parsed. Returns true on success. */
bool ipv8_prefix_parse(const char *str, struct ipv8_parsed *out);

/* RFC 1071 16-bit one's complement checksum over the header. */
uint16_t ipv8_hdr_checksum(const struct ipv8hdr *hdr);

/*
 * Validate a header: version == 8, ihl >= 7, header length consistent with
 * tot_len, and checksum correct (when check != 0).
 * Returns true when valid.
 */
bool ipv8_hdr_validate(const struct ipv8hdr *hdr);

/* True when both RNs are zero (IPv4-compatible address pair). */
bool ipv8_is_ipv4_compatible(const struct ipv8hdr *hdr);

/* Reserved-RN helpers (host order). */
bool ipv8_rn_is_reserved(uint32_t rn);
const char *ipv8_rn_reserved_name(uint32_t rn);

/* Dotted-quad helpers. */
bool ipv8_la_format(char *buf, size_t buflen, uint32_t la);
bool ipv8_la_parse(const char *str, uint32_t *la);

#endif /* IPV8_CORE_H */
