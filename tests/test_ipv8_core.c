// SPDX-License-Identifier: GPL-2.0
/* Unit tests for IPv8 core helpers (draft-thain-ipv8-03). */
#include "ipv8_core.h"

#include <stdio.h>
#include <string.h>

static int failures;
static int checks;

#define CHECK(cond)							      \
	do {								      \
		checks++;						      \
		if (!(cond)) {					      \
			failures++;					      \
			printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
		}							      \
	} while (0)

#define CHECK_STR(got, want)						      \
	do {								      \
		checks++;						      \
		if (strcmp((got), (want)) != 0) {				      \
			failures++;					      \
			printf("FAIL %s:%d: got \"%s\" want \"%s\"\n",	      \
			       __FILE__, __LINE__, (got), (want));	      \
		}							      \
	} while (0)

static uint32_t be32(uint32_t x) { return __builtin_bswap32(x); }
static uint16_t be16(uint16_t x) { return __builtin_bswap16(x); }

static void test_layout(void)
{
	CHECK(sizeof(struct ipv8hdr) == 28);
	CHECK(IPV8_MIN_HDR_LEN == 28);
	CHECK(IPV8_MIN_IHL == 7);
	CHECK(IPV8_VERSION == 8);
	CHECK(ETH_P_IPV8 == 0x8080);
	CHECK(AF_INET8 == 19);
	CHECK(sizeof(struct sockaddr_in8) == 16);
	CHECK(IPV8_FWD_NATIVE == 0);
	CHECK(IPV8_FWD_VRF == 1);
	CHECK(offsetof(struct ipv8hdr, version_ihl) == 0);
	CHECK(offsetof(struct ipv8hdr, tos) == 1);
	CHECK(offsetof(struct ipv8hdr, tot_len) == 2);
	CHECK(offsetof(struct ipv8hdr, id) == 4);
	CHECK(offsetof(struct ipv8hdr, frag_off) == 6);
	CHECK(offsetof(struct ipv8hdr, ttl) == 8);
	CHECK(offsetof(struct ipv8hdr, protocol) == 9);
	CHECK(offsetof(struct ipv8hdr, check) == 10);
	CHECK(offsetof(struct ipv8hdr, saddr_rn) == 12);
	CHECK(offsetof(struct ipv8hdr, saddr_la) == 16);
	CHECK(offsetof(struct ipv8hdr, daddr_rn) == 20);
	CHECK(offsetof(struct ipv8hdr, daddr_la) == 24);
	CHECK(sizeof(struct ipv8_addr) == 8);
	CHECK(strcmp(IPV8_GENL_NAME, "ipv8") == 0);
	CHECK(IPV8_GENL_VERSION == 1);
}

static void test_format(void)
{
	char buf[64];

	CHECK(ipv8_addr_format(buf, sizeof(buf), 0, 0xc0000201u) > 0);
	CHECK_STR(buf, "0-192.0.2.1");
	CHECK(ipv8_addr_format(buf, sizeof(buf), 64512, 0x0a000001u) > 0);
	CHECK_STR(buf, "64512-10.0.0.1");
	CHECK(ipv8_addr_format(buf, sizeof(buf), 16777215, 0x0a000001u) > 0);
	CHECK_STR(buf, "16777215-10.0.0.1");
	CHECK(ipv8_addr_format(buf, sizeof(buf), 0x7f000001u,
			       0x0a000001u) > 0);
	CHECK_STR(buf, "127.0.0.1-10.0.0.1");
	CHECK(ipv8_addr_format(buf, sizeof(buf), 0x64400001u,
			       0xc6336402u) > 0);
	CHECK_STR(buf, "100.64.0.1-198.51.100.2");
	CHECK(ipv8_addr_format(buf, sizeof(buf), 0xde000001u,
			       0x0a000001u) > 0);
	CHECK_STR(buf, "222.0.0.1-10.0.0.1");
	CHECK(ipv8_prefix_format(buf, sizeof(buf), 0, 0xc0000201u, 24) > 0);
	CHECK_STR(buf, "0-192.0.2.1/24");
	CHECK(ipv8_prefix_format(buf, sizeof(buf), 0, 0xc0000201u, 0) > 0);
	CHECK_STR(buf, "0-192.0.2.1/0");
	CHECK(ipv8_prefix_format(buf, sizeof(buf), 0, 0xc0000201u, 32) > 0);
	CHECK_STR(buf, "0-192.0.2.1/32");
	CHECK(ipv8_prefix_format(buf, sizeof(buf), 0, 0xc0000201u, 33) == 0);
	CHECK(ipv8_addr_format(buf, 5, 0, 0xc0000201u) == 0);
}
static void test_parse(void)
{
	uint32_t rn = 1, la = 1;
	struct ipv8_parsed p;

	CHECK(ipv8_addr_parse("0-192.0.2.1", &rn, &la));
	CHECK(rn == 0 && la == 0xc0000201u);
	CHECK(ipv8_addr_parse("64512-10.0.0.1", &rn, &la));
	CHECK(rn == 64512 && la == 0x0a000001u);
	CHECK(ipv8_addr_parse("16777215-10.0.0.1", &rn, &la));
	CHECK(rn == 16777215);
	CHECK(ipv8_addr_parse("127.0.0.1-10.0.0.1", &rn, &la));
	CHECK(rn == 0x7f000001u);
	CHECK(ipv8_addr_parse("100.64.0.1-198.51.100.2", &rn, &la));
	CHECK(rn == 0x64400001u && la == 0xc6336402u);
	CHECK(ipv8_addr_parse("255.255.255.255-255.255.255.255", &rn, &la));
	CHECK(rn == 0xffffffffu && la == 0xffffffffu);

	CHECK(!ipv8_addr_parse("", &rn, &la));
	CHECK(!ipv8_addr_parse("-", &rn, &la));
	CHECK(!ipv8_addr_parse("0", &rn, &la));
	CHECK(!ipv8_addr_parse("0-192.0.2", &rn, &la));
	CHECK(!ipv8_addr_parse("0-192.0.2.1.2", &rn, &la));
	CHECK(!ipv8_addr_parse("0-256.0.2.1", &rn, &la));
	CHECK(!ipv8_addr_parse("0-192.0.2.-1", &rn, &la));
	CHECK(!ipv8_addr_parse("192.0.2.1", &rn, &la));
	CHECK(!ipv8_addr_parse("0.0.0.1-10.0.0.1", &rn, &la));
	CHECK(!ipv8_addr_parse("00-10.0.0.1", &rn, &la));
	CHECK(!ipv8_addr_parse("16777216-10.0.0.1", &rn, &la));
	CHECK(!ipv8_addr_parse("4294967296-10.0.0.1", &rn, &la));
	CHECK(!ipv8_addr_parse("0-10.0.0.1 ", &rn, &la));
	CHECK(!ipv8_addr_parse(" 0-10.0.0.1", &rn, &la));
	CHECK(!ipv8_addr_parse("0-10.0.0.1/33", &rn, &la));
	CHECK(!ipv8_addr_parse("0-10.0.0.1/x", &rn, &la));

	CHECK(ipv8_prefix_parse("0-192.0.2.0/24", &p));
	CHECK(p.has_prefix && p.prefix_len == 24 && p.rn == 0);
	CHECK(ipv8_prefix_parse("0-192.0.2.1/0", &p));
	CHECK(p.has_prefix && p.prefix_len == 0);
	CHECK(ipv8_prefix_parse("0-192.0.2.1/32", &p));
	CHECK(p.has_prefix && p.prefix_len == 32);
	CHECK(ipv8_prefix_parse("127.0.0.1-10.0.0.1/16", &p));
	CHECK(p.rn == 0x7f000001u && p.prefix_len == 16);
	CHECK(!ipv8_prefix_parse("0-192.0.2.1/33", &p));
	CHECK(!ipv8_prefix_parse("0-192.0.2.1/032", &p));
	CHECK(!ipv8_prefix_parse("0-192.0.2.1/", &p));
	CHECK(!ipv8_prefix_parse("0-192.0.2.1/24/8", &p));
	CHECK(!ipv8_prefix_parse("0-192.0.2.1/-1", &p));
}

static void test_reserved(void)
{
	CHECK(ipv8_rn_is_reserved(0x7f000001u));
	CHECK(ipv8_rn_is_reserved(0x64400001u));
	CHECK(ipv8_rn_is_reserved(0xde000001u));
	CHECK(!ipv8_rn_is_reserved(0));
	CHECK(!ipv8_rn_is_reserved(0x0a000001u));
	CHECK(!ipv8_rn_is_reserved(0x7e000001u));
	CHECK_STR(ipv8_rn_reserved_name(0x7f000001u), "private-internal");
	CHECK_STR(ipv8_rn_reserved_name(0x64400001u), "rine-peering");
	CHECK_STR(ipv8_rn_reserved_name(0xde000001u), "interior-link");
	CHECK(ipv8_rn_reserved_name(0x0a000001u) == NULL);
	CHECK(ipv8_rn_is_decimal(be32(0)) == 1);
	CHECK(ipv8_rn_is_decimal(be32(0x00ffffff)) == 1);
	CHECK(ipv8_rn_is_decimal(be32(0x01000000)) == 0);
	CHECK(ipv8_rn_reserved(be32(0x7f000001)) == 1);
}
static struct ipv8hdr mkhdr(void)
{
	struct ipv8hdr h;

	memset(&h, 0, sizeof(h));
	h.version_ihl = (IPV8_VERSION << 4) | IPV8_MIN_IHL;
	h.tos = 0;
	h.tot_len = be16(28);
	h.id = be16(0x1234);
	h.frag_off = 0;
	h.ttl = 64;
	h.protocol = 17;
	h.check = 0;
	h.saddr_rn = 0;
	h.saddr_la = be32(0x0a000001);
	h.daddr_rn = be32(0x7f000001);
	h.daddr_la = be32(0xc0000201);
	return h;
}

static void test_checksum(void)
{
	struct ipv8hdr h = mkhdr();
	uint16_t sum;

	CHECK(ipv8_hdr_checksum(NULL) == 0);
	CHECK(ipv8_hdr_validate(NULL) == false);
	CHECK(ipv8_is_ipv4_compatible(NULL) == false);

	h.check = 0;
	sum = ipv8_hdr_checksum(&h);
	CHECK(sum != 0);
	h.check = be16(sum);
	CHECK(ipv8_hdr_checksum(&h) == sum);
	CHECK(ipv8_hdr_validate(&h) == true);

	h.check = be16((uint16_t)(sum ^ 0x0001));
	CHECK(ipv8_hdr_validate(&h) == false);

	h = mkhdr();
	h.check = be16(ipv8_hdr_checksum(&h));
	h.version_ihl = (IPV8_VERSION << 4) | 8;
	h.tot_len = be16(32);
	h.check = be16(ipv8_hdr_checksum(&h));
	CHECK(ipv8_hdr_validate(&h) == true);

	h = mkhdr();
	h.check = be16(ipv8_hdr_checksum(&h));
	h.version_ihl = (7 << 4) | IPV8_MIN_IHL;
	CHECK(ipv8_hdr_validate(&h) == false);

	h = mkhdr();
	h.check = be16(ipv8_hdr_checksum(&h));
	h.version_ihl = (IPV8_VERSION << 4) | 6;
	CHECK(ipv8_hdr_validate(&h) == false);

	h = mkhdr();
	h.check = be16(ipv8_hdr_checksum(&h));
	h.tot_len = be16(27);
	CHECK(ipv8_hdr_validate(&h) == false);

	h = mkhdr();
	h.check = be16(ipv8_hdr_checksum(&h));
	h.tot_len = be16(0xffff);
	h.check = be16(ipv8_hdr_checksum(&h));
	CHECK(ipv8_hdr_validate(&h) == true);
}

static void test_v4compat(void)
{
	struct ipv8hdr h = mkhdr();

	CHECK(ipv8_is_ipv4_compatible(&h) == false);
	h.daddr_rn = 0;
	CHECK(ipv8_is_ipv4_compatible(&h) == true);
	h.saddr_rn = be32(0x00000001);
	CHECK(ipv8_is_ipv4_compatible(&h) == false);
	h.saddr_rn = 0;
	h.daddr_rn = be32(0x7f000001);
	CHECK(ipv8_is_ipv4_compatible(&h) == false);
}

int main(void)
{
	test_layout();
	test_format();
	test_parse();
	test_reserved();
	test_checksum();
	test_v4compat();
	printf("%d checks, %d failures\n", checks, failures);
	return failures ? 1 : 0;
}
